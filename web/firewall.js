const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.hash.slice(1));
if (['ip', 'domain', 'asn'].includes(params.get('kind'))) {
  $('kind').value = params.get('kind');
  $('target').value = params.get('target') || '';
  $('device').value = params.get('device') || '';
}
const pairingRequested = location.hash === '#pair';
if (!pairingRequested) history.replaceState(null, '', location.pathname);
if (location.pathname === '/egress-lens/') import('./session.js');
$('back').onclick = () => location.assign('http://' + location.hostname + ':8472/');
let state,
  busy = false,
  clearCode;
const names = { ip: 'IPv4', domain: 'Domain', asn: 'Operator' };
const format = (t) =>
  new Date(t).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
function present(id, rows, empty) {
  const box = $(id);
  const stamp = JSON.stringify(rows) + String(state.dns);
  if (box.dataset.stamp === stamp) return;
  box.dataset.stamp = stamp;
  box.replaceChildren();
  if (!rows.length) {
    const p = document.createElement('p');
    p.className = 'empty';
    p.textContent = empty;
    box.append(p);
  }
  for (const r of rows) {
    const entry = document.createElement('div'),
      text = document.createElement('div'),
      heading = document.createElement('strong'),
      subtitle = document.createElement('p');
    entry.className = 'line entry';
    heading.textContent = r.target;
    const scope = r.device === '*' ? 'All clients' : r.device;
    subtitle.textContent =
      names[r.kind] +
      ' · ' +
      scope +
      ' · ' +
      (r.id ? (r.expires ? 'Until ' + format(r.expires) : 'Until removed') : format(r.at));
    text.append(heading, subtitle);
    if (r.id) {
      const note = document.createElement('p');
      note.textContent = !r.current
        ? 'Different network'
        : r.active
          ? 'Active'
          : state.phase === 'on' && r.kind === 'domain' && !state.dns
            ? 'DNS filter off'
            : 'Saved';
      text.append(note);
      const button = document.createElement('button');
      button.textContent = 'Unblock';
      button.onclick = () => request('remove', { id: r.id });
      entry.append(text, button);
    } else {
      const badge = document.createElement('strong');
      badge.textContent = '×' + r.count;
      entry.append(text, badge);
    }
    box.append(entry);
  }
}
function impact() {
  const kind = $('kind').value;
  $('device').disabled = $('all').checked;
  $('target').placeholder = { ip: 'Public IPv4 address', asn: 'AS number', domain: 'example.com' }[kind];
  $('impact').textContent = {
    domain: state?.dns
      ? 'Set the client’s DNS to ' +
        state.address +
        ' only. Cached answers and encrypted DNS may bypass this rule.'
      : 'Requires the DNS filter and a client configured to use it.',
    asn: 'Blocks every mapped IPv4 range on this operator. Unrelated apps and websites can lose access.',
    ip: 'Shared IPs can serve more than one site.',
  }[kind];
  $('submit').textContent =
    state?.phase === 'on' && (kind !== 'domain' || state.dns) ? 'Block destination' : 'Save rule';
}
$('kind').onchange = $('all').onchange = impact;
function render(s) {
  if (state && state.profile !== s.profile) {
    $('device').value = '';
    $('all').checked = false;
    $('error').textContent = 'Gateway changed. Check the client address again.';
  }
  state = s;
  $('console').hidden = pairingRequested && s.local;
  if (s.pairing) {
    const { count, expires, pending } = s.pairing;
    $('paired').textContent = count
      ? count + ' paired ' + (count === 1 ? 'browser' : 'browsers') + ' · Next expiry ' + format(expires)
      : 'No paired browsers';
    if (!pending && clearCode) {
      clearTimeout(clearCode);
      clearCode = undefined;
      $('code').textContent = 'Code no longer active.';
    }
    if (pairingRequested) {
      document.title = 'Egress Lens · Remote access';
      document.querySelector('h1').textContent = 'Remote access';
      $('access').hidden = false;
      $('scope').textContent = 'Meshnet · Local controls';
      $('pairTools').hidden = false;
      return;
    }
  }

  $('pairTools').hidden = $('power').hidden = !s.local;

  $('scope').textContent = (s.local ? 'Local' : 'Meshnet') + ' · ' + (s.network || 'No gateway profile');
  const off = s.phase === 'off';
  const on = s.phase === 'on';
  $('phase').textContent = {
    off: 'Firewall off',
    on: 'Firewall on',
    starting: 'Waiting for administrator approval',
    syncing: 'Applying rules…',
    stopping: 'Stopping…',
    unconfirmed: 'Worker unresponsive',
  }[s.phase];
  $('phase').classList.toggle('on', on);
  $('hint').textContent =
    s.message ||
    (s.gateway !== 'on'
      ? 'Start the Wi-Fi gateway on the PC first.'
      : off
        ? 'Rules are saved but inactive. Start filtering on the PC.'
        : on
          ? s.dns
            ? 'Forwarded IPv4 · DNS available at ' + s.address
            : 'Forwarded IPv4 · DNS filter off'
          : 'Enforcement has not been confirmed.');
  $('dnsInfo').textContent =
    'With the DNS filter on, set the device’s only DNS server to ' +
    (s.address || 'the PC’s Wi-Fi IP') +
    '. Allowed requests go to the router.';
  $('toggle').textContent = off ? 'Start firewall' : 'Stop firewall';
  $('toggle').disabled = off ? s.gateway !== 'on' : s.phase === 'stopping';
  $('dns').disabled = !off;
  if (on) $('dns').checked = s.dns;
  $('submit').disabled = !s.network;
  if ($('clients').dataset.list !== s.devices.join()) {
    $('clients').replaceChildren(...s.devices.map((ip) => new Option(ip, ip)));
    $('clients').dataset.list = s.devices.join();
  }
  $('count').textContent = s.rules.filter((r) => r.active).length + ' active · ' + s.rules.length + ' saved';
  $('total').textContent = s.events.length + ' recent';
  present('rules', s.rules, 'No rules saved. Add a destination to get started.');
  present('events', s.events, 'No blocked activity recorded.');
  impact();
}
async function request(action, options = {}) {
  if (busy) {
    if (action !== 'state') $('error').textContent = 'Still refreshing. Please try again.';
    return;
  }
  busy = true;
  if (action !== 'state') $('error').textContent = '';
  try {
    const response = await fetch('./api', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Egress-Lens': '1',
      },
      body: JSON.stringify({ action, ...options }),
      signal: AbortSignal.timeout(10000),
    });
    const data = await response.json();
    if ([401, 403].includes(response.status) && location.pathname === '/egress-lens/') {
      document.body.replaceChildren();
      location.replace(location.pathname);
      return;
    }
    if (!response.ok) {
      throw Error(data.error);
    }
    if (action === 'pair') {
      clearTimeout(clearCode);
      $('access').hidden = false;
      $('code').textContent = 'Pairing code · ' + data.code + ' · Valid once for two minutes';
      clearCode = setTimeout(() => {
        clearCode = undefined;
        $('code').textContent = 'Code expired. Select Pair phone for a new code.';
      }, 120000);
    } else {
      if (action === 'revoke') {
        clearTimeout(clearCode);
        clearCode = undefined;
        $('access').hidden = false;
        $('code').textContent = 'All remote browsers signed out.';
      }
      if (action === 'add') $('target').value = '';
      render(data);
    }
  } catch (e) {
    $('error').textContent = e.message;
    if (action === 'state') {
      $('phase').textContent = 'Disconnected · last known status';
      $('phase').classList.remove('on');
    }
  } finally {
    busy = false;
  }
}
$('pair').onclick = () => request('pair');
$('revoke').onclick = () => {
  if (confirm('Sign out all remote browsers on both the dashboard and firewall?')) request('revoke');
};

$('toggle').onclick = () => {
  if (state.phase === 'off') request('start', { profile: state.profile, dns: $('dns').checked });
  else if (!state.dns || confirm('Restore client DNS settings before stopping the DNS filter. Stop now?'))
    request('stop');
};
$('add').onsubmit = (e) => {
  e.preventDefault();
  const kind = $('kind').value;
  if (kind === 'asn' && !confirm('Block all IPv4 ranges for this operator? Other services may be affected.'))
    return;
  request('add', {
    kind,
    target: $('target').value,
    device: $('all').checked ? '*' : $('device').value.trim(),
    minutes: Number($('duration').value),
    profile: state.profile,
  });
};
request('state').then(() => {
  if (pairingRequested && state?.local) {
    $('access').hidden = false;
    $('code').textContent = 'Select Pair phone above to create a single-use code.';
    $('pair').focus();
  }
});
setInterval(() => {
  if (!document.hidden && state) request('state');
}, 3000);
