import { classify, parseTrust } from './model.js';
import { parse } from './parse.js';

import {
  lookup,
  basicAddress,
  networkDirectory,
  networkActivity,
  advisoryStatus,
  threatScan,
  activitySummary,
} from './reputation.js';

const $ = (id) => document.getElementById(id);
const icons = {
  up: 'M12 16V3m-5 5 5-5 5 5M4 15v5h16v-5',
  down: 'M12 3v13m-5-5 5 5 5-5M4 15v5h16v-5',
  lock: 'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3',
  shield: 'M12 3 4 6v6q0 6 8 10 8-4 8-10V6zM8 12l3 3 5-6',
  search: 'M16 16l5 5M18 10a8 8 0 1 0-16 0 8 8 0 1 0 16 0',
  device: 'M3 4h18v12H3zM8 20h8m-4 0v-4',
  flow: 'M2 13h5l3-9 4 16 3-9h5',
  box: 'M12 2 3 7v10l9 5 9-5V7zM3 7l9 5 9-5M12 12v10M7.5 4.5l9 5',
  bell: 'M5 10a7 7 0 0 1 14 0c0 6 2 5 2 7H3c0-2 2-1 2-7M10 20a2.5 2.5 0 0 0 4 0',
  settings: 'M3 7h4m4 0h10M3 17h10m4 0h4M11 7a2 2 0 1 1-4 0 2 2 0 0 1 4 0M17 17a2 2 0 1 1-4 0 2 2 0 0 1 4 0',
  link: 'M2 9a16 16 0 0 1 20 0M5 13a11 11 0 0 1 14 0M8.5 16.5a6 6 0 0 1 7 0M12 20h.1',
  sort: 'M7 20V4L3 8M7 4l4 4m6-4v16l-4-4m4 4 4-4',
  pause: 'M8 5v14M16 5v14',
  play: 'M7 4v16l13-8z',
  left: 'm15 6-6 6 6 6',
  right: 'm9 6 6 6-6 6',
  close: 'M6 6l12 12M18 6 6 18',
  help: 'M22 12A10 10 0 1 1 2 12a10 10 0 0 1 20 0M9 9a3 3 0 1 1 4 3l-1 1v1m0 3h.1',
  globe: 'M22 12A10 10 0 1 1 2 12a10 10 0 0 1 20 0M2 12h20M12 2c-6 5-6 15 0 20 6-5 6-15 0-20',
  arrow: 'M5 19 19 5M5 5h14v14',
  clock: 'M22 12A10 10 0 1 1 2 12a10 10 0 0 1 20 0M12 6v6l4 2',
  list: 'M4 6h1m4 0h11M4 12h1m4 0h11M4 18h1m4 0h11',
  flag: 'M5 21V4q4-2 8 0t7 0v10q-3 2-7 0t-8 0',
};
function icon(k, w = 16) {
  return (
    '<i><svg width="' +
    w +
    '" height="' +
    w +
    '" viewBox="0 0 24 24" stroke="currentColor" fill="none" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" aria-hidden="true"><path d="' +
    icons[k] +
    '"/></svg></i>'
  );
}
document.querySelectorAll('[data-icon]').forEach((e) => (e.outerHTML = icon(e.dataset.icon)));
function esc(v) {
  return String(v)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}
function size(n) {
  if (n == null) return '—';
  const exp = Math.min(4, Math.floor(Math.log(Math.max(1, n)) / Math.log(1024)));
  return (n / 1024 ** exp).toFixed(exp ? 1 : 0) + ' ' + ['B', 'KiB', 'MiB', 'GiB', 'TiB'][exp];
}
const local = ['127.0.0.1', 'localhost'].includes(location.hostname);
const meshSession = location.pathname === '/egress-lens/';
if (meshSession) import('./session.js');
$('pairPhone').onclick = () => location.assign('http://' + location.hostname + ':8473/#pair');
const time = (ts) => new Date(ts).toLocaleTimeString('en-GB');
const date = (ts) =>
  new Date(ts).toLocaleString('en-GB', {
    day: 'numeric',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
  });
const pill = (r) => `<span class="pill p${r.priority}">${esc(r.status)}</span>`;
const key = (r) => JSON.stringify([r.device, r.host]);
const perPage = 8;
const tabs = ['traffic', 'networks', 'payloads', 'devices'];
let view = 'traffic',
  section = 'Overview',
  payloadIndex = 0,
  paused = false,
  expanded = false;
let input,
  results = [],
  trust,
  selected,
  filtered = [],
  page = 0,
  savedTrust = [];
let latest,
  live = false,
  generation = 0;
let groups = new Map(),
  payloadCount = 0,
  deviceStats = new Map();
$('threads').innerHTML = Array.from(
  { length: 86 },
  (_, i) =>
    `<path opacity="${0.08 + i / 250}" d="M430 ${401 + i * 0.18}C870 ${160 + i * 2.9} 1120 ${530 - i * 4} 1590 ${-25 + i * 5}"/>`,
).join('');
$('router').hidden = !local;
$('settings').onclick = () => {
  modal('Monitor settings', '');
  $('tools').hidden = false;
};
$('gatewayChip').onclick = () => {
  $('settings').click();
  if (local && gatewayState?.phase === 'off' && gatewayState?.key && !$('sharingToggle').disabled) {
    void updateSharing(true);
  }
};
function canBlock(r) {
  return (
    live && latest?.gateway === 'Wi-Fi gateway' && latest.covered.includes(r.device) && !$('firewall').hidden
  );
}
function firewallLink(options) {
  const url = new URL('/', location.href);
  url.port = '8473';
  if (options) url.hash = new URLSearchParams(options).toString();
  location.assign(url);
}
$('firewall').onclick = () => firewallLink();
let scan, evidenceByPair;
$('scanThreats').onclick = () => {
  const { findings, addresses, checked, operators, portRecords } = scan;
  const rows = findings.map((item) => ({ ...item, evidence: [...item.evidence] }));
  modal(
    'Threat scan',
    `
    <p><b>${plural(rows.length, 'connection group')} to review</b> · ${time(Date.now())}</p>
    <p>Spamhaus DROP checked ${checked} of ${addresses} public IPs. ASN-DROP checked ${plural(operators, 'operator')}. Direct mail checks covered ${portRecords} of ${input.flows.length} records.</p>
    ${!directory ? '<p class="advisory">' + esc(stateLabel()) + '</p>' : ''}
    ${directory && ['drop4', 'drop6', 'dropAS'].some((k) => advisoryStatus({ dropDate: directory.dates[k] }) !== 'No match') ? '<p class="advisory">Some lists are missing or outdated. Refresh the network directory on the PC.</p>' : ''}
    ${portRecords < input.flows.length ? '<p class="note">Some records lack port information. Older live collectors need a restart for direct mail checks.</p>' : ''}
    <p class="note">Local checks for the entire snapshot, including filtered rows. A match is a reason to investigate. Mail servers may use TCP port 25 legitimately. No message content is examined.</p>
    <div id="scanRows"></div><button id="scanMore" hidden>Show more</button>
    <p class="note">${esc(directory?.dates.credit || '')} · Lists older than 72 hours are skipped.</p>`,
  );
  let offset = 0;
  const more = () => {
    for (const row of rows.slice(offset, offset + 30)) {
      const item = document.createElement('button');
      item.className = 'scanFinding';
      item.innerHTML =
        '<strong>' +
        esc(row.host) +
        '</strong><span>' +
        esc(row.device) +
        '</span><small>' +
        esc(row.evidence.slice(0, 5).join(' · ')) +
        '</small>';
      item.onclick = () => {
        const record = results.find((r) => key(r) === key(row));
        if (!record) {
          item.textContent = 'This connection is no longer in the live window.';
          return;
        }
        $('modal').close();
        switchView('traffic');
        $('search').value = row.host;
        $('device').value = row.device;
        filter();
        page = Math.max(0, Math.floor(filtered.indexOf(record) / perPage));
        choose(record);
      };
      $('scanRows').append(item);
    }
    offset += 30;
    $('scanMore').hidden = offset >= rows.length;
  };
  $('scanMore').onclick = more;
  more();
};
let directory,
  networkError = false,
  networkPage = 0,
  activity;
const ipCache = new Map();
function resolveAddress(text) {
  if (!ipCache.has(text)) {
    if (ipCache.size >= 25000) ipCache.clear();
    ipCache.set(text, directory ? directory.resolve(text) : basicAddress(text));
  }
  return ipCache.get(text);
}
// Refresh visible tabs daily. Leaving a phone tab in the background should
// neither trigger transfers nor cause it to miss a refresh on returning.
let nextRefresh = 0;
async function loadDirectory() {
  if (Date.now() < nextRefresh) return;
  nextRefresh = Infinity;
  try {
    const response = await fetch('./reputation-data.js', {
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(60000),
    });
    if (!response.ok || response.status === 204) throw Error('Network directory unavailable');
    directory = await networkDirectory(await response.json());
    ipCache.clear();
    networkError = false;
    nextRefresh = Date.now() + 24 * 3600000;
  } catch {
    networkError = true;
    nextRefresh = Date.now() + 3600000;
  }
  if (input) update(true);
}
function refreshVisibleDirectory() {
  if (!document.hidden) void loadDirectory();
}
document.addEventListener('visibilitychange', refreshVisibleDirectory);
setInterval(refreshVisibleDirectory, 60000);
const stateLabel = () => (networkError ? 'Network directory unavailable' : 'Loading network directory…');
const networkName = (p) =>
  p.operator || p.cloud?.vendor || p.special || (directory ? 'Unmapped address' : stateLabel());
const profilesFor = (r) => Array.from(activity.byPair.get(key(r)) ?? []);
const plural = (n, label) => n + ' ' + label + (n === 1 ? '' : 's');
const listed = (item) => advisoryStatus(item.profile) === 'Listed';
function infoLine(label, value) {
  return `<div class="info"><span>${esc(label)}</span><b>${esc(value)}</b></div>`;
}
function providerSearch(p, q) {
  return [
    p.ip,
    p.operator,
    p.description,
    p.asn ? 'AS' + p.asn : '',
    p.country,
    p.cc,
    p.range,
    p.cloud?.vendor,
    p.cloud?.region,
    ...(p.cloud?.services ?? []),
  ].some((s) => s && s.toLowerCase().includes(q));
}
function matchNetwork(r, q) {
  const entries = activity.byPair.get(key(r));
  if (!entries) return false;
  for (const item of entries) {
    if (
      q === 'drop:listed'
        ? listed(item)
        : /^as\d+$/.test(q)
          ? q === 'as' + item.profile.asn
          : providerSearch(item.profile, q)
    )
      return true;
  }
  return false;
}
function browseNetwork(term) {
  switchView('traffic');
  $('search').value = term;
  filter();
  $('title').scrollIntoView({ block: 'start' });
}
function networkSources() {
  if (!directory)
    return (
      esc(stateLabel()) +
      (networkError ? ' · Run <code>npm run networks</code> on the monitor and reload.' : '')
    );
  const dates = directory.dates;
  const old = Date.now() - Date.parse(dates.v4) > 30 * 86400000;
  return `<strong>Local directory</strong>${networkError ? '<p>Refresh failed. Showing the last available directory.</p>' : ''}
    <p>IPtoASN · IPv4 ${esc(dates.v4)} · IPv6 ${esc(dates.v6)}${old ? ' · Over 30 days old' : ''}<br>
    AWS ${esc(dates.aws)} · Google Cloud ${esc(dates.gcp)}<br>
    Spamhaus DROP · IPv4 ${esc(dates.drop4.slice(0, 10))} · IPv6 ${esc(dates.drop6.slice(0, 10))} · ASN-DROP ${esc(dates.dropAS?.slice(0, 10) || 'unavailable')}<br>${esc(dates.credit)}</p>
    <p>Countries describe network registration. Shared hosting can serve many apps. A list match calls for investigation. Absence from a list gives no assurance of safety.</p>`;
}
function showNetworks() {
  const nets = [...activity.byAS.values()].sort((a, b) => b.bytes - a.bytes || b.ips.size - a.ips.size);
  const items = [...activity.byIP.values()];
  const hits = items.filter(listed);
  const known = items.filter((i) => i.profile.asn).length;
  const total = items.reduce((n, i) => n + (i.bytes ?? 0), 0);
  const stale = items.some((i) => advisoryStatus(i.profile) === 'Outdated');
  $('netCount').textContent = nets.length;
  $('netSummary').innerHTML =
    `<span>${directory ? known + ' of ' + items.length + ' destination IPs mapped' : esc(stateLabel())}</span>
    ${
      hits.length
        ? `<button class="advisory" id="listHits">Review ${plural(hits.length, 'listed IP')}</button>`
        : directory && items.length
          ? `<span>${stale ? 'DROP data needs refresh' : items.some((i) => i.profile.dropDate) ? 'No IP range matches' : 'No public IPs to check'}</span>`
          : ''
    }`;
  if ($('listHits')) $('listHits').onclick = () => browseNetwork('drop:listed');
  networkPage = Math.min(networkPage, Math.max(0, Math.ceil(nets.length / perPage) - 1));
  const start = networkPage * perPage;
  $('netRows').innerHTML =
    nets
      .slice(start, start + perPage)
      .map((n) => {
        const p = n.profile;
        return `<button class="netRow" data-asn="${p.asn}">
      <span class="avatar">${icon('globe', 18)}</span>
      <span class="netName"><strong>${esc(networkName(p))}</strong>
      <small>AS${p.asn}${p.country ? ' · ' + esc(p.country) : ''}</small></span>
      <span class="netCounts">${plural(n.ips.size, 'IP')} · ${plural(n.devices.size, 'device')}</span>
      <meter min="0" max="${total || 1}" value="${n.bytes ?? 0}" aria-label="Share of measured IP traffic"></meter>
      <span class="netBytes">${amount(n)}</span>${icon('right')}</button>`;
      })
      .join('') ||
    '<p class="empty">' +
      (directory
        ? 'No mapped addresses in this window. Hostname-only records have no observed IP.'
        : esc(stateLabel())) +
      '</p>';
  $('netPage').textContent = nets.length
    ? `${start + 1}–${Math.min(nets.length, start + perPage)} of ${nets.length}`
    : '';
  $('netPrev').disabled = networkPage === 0;
  $('netNext').disabled = start + perPage >= nets.length;
  $('netCredits').innerHTML = networkSources();
}
$('netPrev').onclick = () => {
  networkPage--;
  showNetworks();
};
$('netNext').onclick = () => {
  networkPage++;
  showNetworks();
};
$('netRows').onclick = (e) => {
  const row = e.target.closest('[data-asn]');
  if (row) browseNetwork('AS' + row.dataset.asn);
};

function networkCard(items) {
  if (!items.length) return '';
  const p = items[0].profile;
  const label = items.length > 1 ? plural(items.length, 'observed IP') : networkName(p);
  const context =
    items.length > 1
      ? 'See each network and range'
      : [p.asn ? 'AS' + p.asn : 'IPv' + p.version, p.cc, p.cloud?.vendor, p.cloud?.region]
          .filter(Boolean)
          .join(' · ');
  return `<button class="netCard" data-tab="Network">
    <span class="avatar">${icon('globe', 18)}</span>
    <span class="netName"><strong>${esc(label)}</strong>
    <small>${esc(context)}</small></span>${icon('right')}</button>`;
}

function ipFacts(item) {
  const p = item.profile,
    status = advisoryStatus(p);
  const net = activity.byAS.get(p.asn);
  return `<section class="facts">
    <div class="line"><strong>${esc(networkName(p))}</strong><span class="sub">IPv${p.version}</span></div>
    ${infoLine('Address', p.ip)}
    ${p.asn ? infoLine('Routing network', 'AS' + p.asn) : ''}
    ${p.country ? infoLine('AS registration', p.country) : ''}
    ${p.range ? infoLine('IP range', p.range) : ''}
    ${
      p.cloud
        ? infoLine('Cloud region', p.cloud.vendor + ' · ' + p.cloud.region) +
          infoLine('Published prefix', p.cloud.cidr) +
          (p.cloud.services.length ? infoLine('Service labels', p.cloud.services.join(', ')) : '')
        : ''
    }
    ${p.asn ? infoLine('Spamhaus ASN-DROP', advisoryStatus({ dropDate: p.dropASDate, dropRange: p.dropAS })) : ''}
    ${p.special ? '' : infoLine('Spamhaus DROP', status + (p.dropDate ? ' · ' + p.dropDate.slice(0, 10) : ''))}
    ${status === 'Listed' ? '<p class="advisory">This address matches ' + esc(p.dropRange) + '. Check the sending app and investigate unexpected activity.</p>' : ''}
    ${infoLine('Across devices', plural(item.devices.size, 'device') + ' · ' + amount(item))}
    ${item.devices.size > 1 ? infoLine('Observed sources', [...item.devices].slice(0, 4).join(', ') + (item.devices.size > 4 ? ' …' : '')) : ''}
    ${item.hosts.size ? infoLine('Logged hostnames', [...item.hosts].slice(0, 4).join(', ') + (item.hosts.size > 4 ? ' …' : '')) : ''}
    ${p.networkDate ? `<p class="note">IPtoASN ${esc(p.networkDate)}${Date.now() - Date.parse(p.networkDate) > 30 * 86400000 ? ' (over 30 days old)' : ''}${p.cloud ? ' · ' + esc(p.cloud.vendor) + ' ' + esc(p.cloud.date) : ''}. Registration and cloud regions may differ from server location. A network match cannot identify the exact app.</p>` : ''}
    ${canBlock(selected) && p.asn && p.version === 4 ? `<button data-block="asn" data-target="AS${p.asn}">Block AS${p.asn}…</button>` : ''}
    ${net ? `<button data-network="${p.asn}">View ${plural(net.ips.size, 'IP')} on AS${p.asn} ${icon('right')}</button>` : ''}
  </section>`;
}
function showAnalysis(r, g, items) {
  const s = activitySummary(g.events, deviceStats.get(r.device)?.bytes);
  const percent =
    s.share === null
      ? 'Unknown'
      : (s.share > 0 && s.share < 0.001 ? '<0.1' : (s.share * 100).toFixed(1)) + '%';
  const limit = 8;
  const summary =
    s.share === null
      ? ''
      : `<p class="activityReadout">${esc(r.device)} sent <b>${esc(percent)}</b> of its measured uploads to this destination across ${plural(s.minutes, 'active minute')}.</p>`;
  return `${summary}${items.slice(0, limit).map(ipFacts).join('')}
    ${items.length > limit ? `<p>Showing ${limit} of ${items.length} IPs. Export the report for the full list.</p>` : ''}
    <section class="block facts"><strong>Activity from this device</strong>
      ${infoLine('Measured bytes', amount(r))}
      ${infoLine('Measured records', s.measured + ' of ' + r.count)}
      ${infoLine('First seen', date(r.first))}
      ${infoLine('Last seen', date(r.last))}
      ${infoLine('Active minutes', s.minutes)}
      ${infoLine('Largest record', size(s.peak))}
      ${s.protocols.length ? infoLine('Logged protocols / ports', s.protocols.slice(0, 8).join(', ')) : ''}
      <p class="note">Based on ${plural(r.count, 'record')} in this window. ${r.missing ? 'Some records lack byte counts. ' : ''}One gateway sample may combine multiple connections.</p>
    </section>`;
}

function switchView(next) {
  view = next;
  section = next === 'payloads' ? 'Payload' : 'Overview';
  expanded = false;
  payloadIndex = 0;
  for (const t of tabs) $(t).setAttribute('aria-pressed', String(t === view));
  $('title').textContent = {
    traffic: 'Outbound traffic',
    payloads: 'Request payloads',
    devices: 'Devices',
    networks: 'Destination networks',
  }[view];
  $('listTitle').textContent = view === 'payloads' ? 'Requests by destination' : 'Connections';
  $('search').value = $('status').value = $('device').value = '';
  $('search').placeholder = view === 'payloads' ? 'Search bodies or hosts' : 'Search IP, network or device';
  $('networkPanel').hidden = view !== 'networks';
  networkPage = 0;
  $('deviceList').hidden = view !== 'devices';
  $('stats').hidden = view !== 'traffic';
  filter();
}
for (const id of tabs) $(id).onclick = () => switchView(id);
function load(texts, refresh = false) {
  const next = parse(texts, { inspectBodies: true });
  if (!next.flows.length)
    throw Error(
      'No usable outbound records. Check the format, time and destination. Skipped ' +
        next.stats.invalid +
        ' invalid, ' +
        next.stats.excluded +
        ' excluded and ' +
        next.stats.unmatched +
        ' unmatched records.',
    );
  if (!refresh) stopWatch();
  leaveLive();
  input = next;
  trust = savedTrust;
  $('mode').textContent = 'Imported';
  $('mode').classList.remove('real');
  if (!refresh) {
    selected = null;
    expanded = false;
    payloadIndex = 0;
  }
  renderInput(refresh);
  if (!refresh && (view === 'devices' || view === 'networks' || payloadCount))
    switchView(payloadCount ? 'payloads' : 'traffic');
}
function renderInput(refresh) {
  const { flows, stats } = input;
  groups = new Map();
  deviceStats = new Map();
  payloadCount = 0;
  let lo = Infinity,
    hi = 0;
  for (const flow of flows) {
    const k = key(flow);
    if (!groups.has(k)) groups.set(k, { events: [], bodies: [], omitted: [] });
    const g = groups.get(k);
    g.events.push(flow);
    if (flow.omitted) g.omitted.push(flow.omitted);
    for (const body of flow.payloads ?? []) {
      g.bodies.push({ ...body, ts: flow.ts });
      payloadCount++;
    }
    if (!deviceStats.has(flow.device))
      deviceStats.set(flow.device, { bytes: null, hosts: new Set(), last: 0, missing: false });
    const device = deviceStats.get(flow.device);
    device.hosts.add(flow.host);
    if (flow.bytes == null) device.missing = true;
    else device.bytes += flow.bytes;
    device.last = Math.max(device.last, flow.ts);
    lo = Math.min(lo, flow.ts);
    hi = Math.max(hi, flow.ts);
  }
  const devices = [...deviceStats.keys()].sort();
  for (const g of groups.values()) if (g.bodies.length > 1) g.bodies.sort((a, b) => b.ts - a.ts);
  const previous = $('device').value;
  if (JSON.stringify(devices) !== $('device').dataset.items) {
    $('device').dataset.items = JSON.stringify(devices);
    $('device').replaceChildren(new Option('All devices', ''), ...devices.map((d) => new Option(d, d)));
  }
  if (!refresh) $('search').value = $('status').value = $('device').value = '';
  else if (devices.includes(previous)) $('device').value = previous;
  $('dates').textContent = live
    ? 'Last 15 minutes' + (latest ? '  ·  ' + time(latest.at) : '')
    : date(lo) + ' – ' + date(hi);
  $('summary').textContent = [
    live ? (local ? 'Local monitor' : 'Meshnet · Read only') : 'Private import',
    flows.length.toLocaleString() + (flows.length === 1 ? ' record' : ' records'),
    stats.invalid ? stats.invalid + ' invalid' : '',
    stats.excluded ? stats.excluded + ' excluded' : '',
    stats.unmatched ? stats.unmatched + ' unmatched' : '',
    latest?.truncated && live ? 'Busy window truncated' : '',
  ]
    .filter(Boolean)
    .join('  ·  ');
  update(refresh);
}
function update(keep = false) {
  results = classify(input.flows, trust);
  activity = networkActivity(input.flows, resolveAddress);
  scan = threatScan(input.flows, resolveAddress);
  evidenceByPair = new Map(scan.findings.map((f) => [key(f), [...f.evidence]]));
  $('scanThreats').hidden = false;
  $('scanLabel').textContent = 'Threat scan' + (scan.findings.length ? ' · ' + scan.findings.length : '');
  $('scanThreats').classList.toggle('hasFindings', scan.findings.length > 0);
  filter(keep);
}
function amount(r) {
  return (r.missing && r.bytes != null ? '≥ ' : '') + size(r.bytes);
}
function chart(events, compact = false) {
  let end = live && latest ? latest.at : 0,
    start = live && latest ? end - 900000 : Infinity;
  if (!live)
    for (const e of events) {
      end = Math.max(end, e.ts);
      start = Math.min(start, e.ts);
    }
  if (!end) return '';
  if (end === start) start = end - 60000;
  const n = compact ? 38 : 54,
    bars = Array(n).fill(0);
  for (const e of events)
    if (e.bytes != null)
      bars[Math.min(n - 1, Math.max(0, Math.floor(((e.ts - start) / (end - start)) * n)))] += e.bytes;
  const max = Math.max(...bars);
  if (!max) return compact ? '' : '<p class="note">No measured bytes in this selection.</p>';
  const height = compact ? 40 : 68;
  const svg =
    `<svg class="chart" role="img" aria-label="Recorded outbound bytes by observation time" viewBox="0 0 ${n * 7} ${height}" preserveAspectRatio="none">` +
    bars
      .map((value, i) => {
        const h = value ? Math.max(4, Math.round((height - 1) * Math.sqrt(value / max))) : 2;
        return `<rect x="${7 * i}" width="4.5" y="${height - h}" height="${h}" rx="2" fill="${value ? '#191919' : '#c2c2c2'}"><title>${time(start + ((end - start) * i) / n)} · ${size(value)}</title></rect>`;
      })
      .join('') +
    '</svg>';
  return compact
    ? svg
    : svg +
        `<div class="line axis"><span>${live ? '15 min ago' : date(start)}</span><span>${live ? (paused ? 'Paused' : 'Now') : date(end)}</span></div>`;
}
function showStats() {
  const rows = filtered.flatMap((r) => groups.get(key(r)).events);
  const bytes = rows.reduce((v, f) => (f.bytes === null ? v : (v ?? 0) + f.bytes), null);
  const cards = [
    ['Data sent', amount({ bytes, missing: rows.some((f) => f.bytes == null) }), 'arrow'],
    ['Destinations', new Set(filtered.map((r) => r.host)).size, 'globe'],
    ['Active devices', new Set(filtered.map((r) => r.device)).size, 'device'],
    ['Sensitive signals', filtered.filter((r) => r.priority >= 4).length, 'shield'],
  ];
  $('stats').innerHTML = cards
    .map(
      ([label, value, img], i) =>
        `<div class="stat"><span>${icon(img, 17)}${label}</span><b>${value}</b>${i === 0 ? chart(rows, true) : ''}</div>`,
    )
    .join('');
}
function showDevices() {
  const all = [...deviceStats.keys(), ...(live ? (latest?.neighbours ?? []) : [])];
  const devices = [...new Set(all)];
  $('deviceList').innerHTML =
    `<div class="heading"><h2>Traffic sources</h2><span id="deviceTotal">${devices.length}</span></div>
    <p class="sub">${live ? 'Cache-only addresses have no traffic in this window and may be offline.' : 'Select a source to filter its traffic.'}</p>` +
    devices
      .map((name, i) => {
        const d = deviceStats.get(name);
        return `<button class="deviceRow" data-device="${i}" ${d ? '' : 'disabled'}>
        <span class="avatar">${icon(name === 'This computer' ? 'device' : 'link', 19)}</span>
        <span>${esc(name)}<small>${d ? d.hosts.size + (d.hosts.size === 1 ? ' destination · ' : ' destinations · ') + time(d.last) : 'Cache only'}</small></span>
        <b>${d ? amount(d) : '—'}</b>${icon('right')}</button>`;
      })
      .join('') +
    (devices.length ? '' : '<p class="empty">Waiting for device activity.</p>');
  $('deviceList').onclick = (e) => {
    const row = e.target.closest('[data-device]');
    if (!row || row.disabled) return;
    switchView('traffic');
    $('device').value = devices[row.dataset.device];
    filter();
  };
}
function filter(keep = false) {
  if (!input) return;
  const q = $('search').value.toLowerCase().trim();
  const order = $('order').value;
  filtered = results.filter((r) => {
    const g = groups.get(key(r));
    return (
      (view !== 'payloads' || g.bodies.length || g.omitted.length) &&
      (!$('device').value || $('device').value === r.device) &&
      (!$('status').value || $('status').value === r.status) &&
      (!q ||
        [r.device, r.host].some((s) => s.toLowerCase().includes(q)) ||
        matchNetwork(r, q) ||
        (view === 'payloads' && g.bodies.some((b) => b.text.toLowerCase().includes(q))))
    );
  });
  if (order === 'latest') filtered.sort((a, b) => b.last - a.last);
  if (order === 'bytes') filtered.sort((a, b) => (b.bytes ?? -1) - (a.bytes ?? -1));
  const index =
    keep && selected && (expanded || page > 0 || section !== 'Overview')
      ? filtered.findIndex((r) => key(r) === key(selected))
      : -1;
  if (index < 0) {
    expanded = false;
    payloadIndex = 0;
    section = view === 'payloads' ? 'Payload' : 'Overview';
  }
  selected = filtered[Math.max(index, 0)];
  page = Math.floor(Math.max(index, 0) / perPage);
  if (view === 'networks') showNetworks();
  if (view === 'devices') showDevices();
  if (view === 'traffic') showStats();
  const hasBodies = payloadCount || input.flows.some((f) => f.omitted);
  $('workspace').hidden = view === 'networks' || view === 'devices' || (view === 'payloads' && !hasBodies);
  $('payloadIntro').hidden = view !== 'payloads';
  if (view === 'payloads') {
    $('payloadIntro').innerHTML = hasBodies
      ? `<div class="line"><strong>${payloadCount} ${payloadCount === 1 ? 'request body' : 'request bodies'}</strong><span class="sub">Private to this tab</span></div>`
      : `<span class="symbol">${icon('box', 30)}</span><h2>${live ? 'Inspect request bodies' : 'No request bodies in these logs'}</h2>
      <p>${live ? 'The live monitor counts bytes. HTTPS request bodies are encrypted between the app and its server.' : 'This export contains traffic metadata only.'} Open a HAR file with request content or an application log with a payload field.</p>
      <div class="actions sourceActions"><button class="primary" id="openBodies">${icon('up')}Import requests</button>
      ${$('watch').hidden ? '' : '<button id="watchBodies">' + $('watch').textContent + '</button>'}</div><p class="note">Files stay in this tab. Reports exclude request bodies.</p>`;
    if ($('watchBodies')) $('watchBodies').onclick = () => $('watch').click();
    if ($('openBodies')) $('openBodies').onclick = () => $('import').click();
  }
  draw();
}
function choose(r) {
  selected = r;
  payloadIndex = 0;
  expanded = true;
  section = view === 'payloads' ? 'Payload' : 'Overview';
  draw();
  if (matchMedia('(max-width:900px)').matches) $('detail').scrollIntoView({ block: 'start' });
}
function draw() {
  const start = page * perPage,
    batch = filtered.slice(start, start + perPage);
  const decisions = live ? (latest?.feedback?.decisions ?? []) : [];
  const decisionFor = (r) => decisions.find((d) => d.device === r.device && d.host === r.host);
  $('total').textContent = filtered.length.toLocaleString();
  $('count').textContent = filtered.length
    ? `${start + 1}–${start + batch.length} of ${filtered.length}`
    : 'No results';
  $('prev').disabled = !page;
  $('next').disabled = start + perPage >= filtered.length;
  const focus = document.activeElement?.closest('.row');
  $('rows').innerHTML =
    batch
      .map((r, i) => {
        const d = decisionFor(r),
          has = groups.get(key(r)).bodies.length > 0;
        const items = profilesFor(r),
          profile = items[0]?.profile;
        const owner =
          items.length === 1 && profile.asn && profile.ip === r.host.replace(/^\[|\]$/g, '')
            ? networkName(profile)
            : null;
        const isListed = items.some(listed);
        return `<button class="row"  data-i="${i}" aria-pressed="${selected === r}">
      <span class="endpoint"><span class="avatar">${icon(has ? 'box' : 'globe', 17)}</span>
      <span><strong title="${esc(r.host)}">${esc(owner || r.host)}</strong><small>${owner ? esc(r.host) + ' · ' : ''}${esc(r.device)}${d ? ' · ' + { allow: 'Allowed', flag: 'Flagged', block: 'Suspect' }[d.action] : ''}</small></span></span>
      ${isListed ? '<span class="pill p5">DROP match</span>' : pill(r)}<span class="num">${amount(r)}</span><span class="num last">${time(r.last)}</span></button>`;
      })
      .join('') ||
    `<p class="empty">${live && !results.length ? 'Waiting for outbound traffic.' : 'No matches. Try another search or filter.'}</p>`;
  if (focus) $('rows').children[focus.dataset.i]?.focus({ preventScroll: true });
  $('detail').classList.toggle('expanded', expanded);
  const r = selected;
  if (!r) {
    $('detail').innerHTML = '<div class="empty">Select a connection to inspect its activity.</div>';
    return;
  }
  const g = groups.get(key(r));
  const d = decisionFor(r);
  const items = profilesFor(r);
  if (section === 'Network' && !items.length) section = 'Overview';
  const rep = lookup(r.host, live ? (latest?.reputation ?? []) : []);
  if (view === 'payloads' && $('search').value.trim()) {
    const term = $('search').value.toLowerCase().trim();
    if (!matchNetwork(r, term) && ![r.device, r.host].some((s) => s.toLowerCase().includes(term)))
      g.matching = g.bodies.filter((b) => b.text.toLowerCase().includes(term));
    else delete g.matching;
  } else delete g.matching;
  const prevRecordScroll = $('recordList')?.scrollTop ?? 0;
  const previous = $('bodyText');
  const scroll = previous?.scrollTop ?? 0;
  const focused = $('detail').contains(document.activeElement) ? document.activeElement.id : '';
  const content =
    section === 'Network'
      ? showAnalysis(r, g, items)
      : section === 'Payload'
        ? renderBody(g)
        : section === 'Records'
          ? renderRecords(g)
          : `
    ${networkCard(items)}<div class="line chartHead"><strong>Data sent</strong><b>${amount(r)}</b></div>
    ${chart(g.events)}
    <section class="block">
      <div class="line"><strong>Telemetry score</strong><span>${r.index} <span class="sub">/ 100</span></span></div>
      <meter min="0" max="100" value="${r.index}" aria-label="Telemetry score"></meter>
      <ul>${r.reasons.map((x) => '<li>' + esc(x === 'No hostname available. Ownership unknown.' && items.some((i) => i.profile.asn) ? 'Only the network operator is known. No application hostname was observed.' : x) + '</li>').join('')}</ul>
      ${rep ? `<p>${esc(rep.owner)} · ${esc(rep.purpose)}<br><small>Matched ${esc(rep.suffix)}</small></p>` : ''}
    </section>
    ${
      live && local
        ? `<section class="block feedback"><strong>Review decision</strong>
      <div class="actions">${[
        ['allow', 'Allow'],
        ['flag', 'Flag'],
        ['block', 'Mark suspect'],
      ]
        .map(
          ([id, label]) =>
            `<button data-feedback="${id}" aria-pressed="${d?.action === id}">${label}</button>`,
        )
        .join('')}</div>
      <p class="note">Decisions label traffic. They don’t enforce firewall rules.</p>
      <p id="fbError" role="alert"></p></section>`
        : live
          ? '<p class="block sub">Read-only access via Meshnet</p>'
          : '<button id="accept">' +
            icon('shield') +
            (r.known ? 'Edit expected hosts' : 'Mark expected') +
            '</button>'
    }`;
  $('detail').innerHTML = `<div class="line"><span class="kicker">${icon('list')}Inspector</span>${pill(r)}
    <button id="closeDetail" class="round" aria-label="Back to connections">${icon('close')}</button></div>
    <h2>${esc(r.host)}</h2><div class="route">${icon('device')}${esc(r.device)}<span>·</span>${time(r.last)}</div>
    ${canBlock(r) && !r.host.includes(':') ? `<button class="blockAction" data-block="${basicAddress(r.host) ? 'ip' : 'domain'}" data-target="${esc(r.host)}">Block destination…</button>` : ''}
    ${evidenceByPair.has(key(r)) ? `<button class="advisory" id="showThreats">${esc(evidenceByPair.get(key(r))[0])} · Review</button>` : ''}
    <div class="segments">${['Overview', ...(items.length ? ['Network'] : []), 'Payload', 'Records'].map((s) => `<button id="tab${s}" data-tab="${s}" aria-pressed="${section === s}">${s}${s === 'Payload' && g.bodies.length ? ' (' + g.bodies.length + ')' : ''}</button>`).join('')}</div>
    ${content}`;
  if ($('bodyText')) $('bodyText').scrollTop = scroll;
  if ($('recordList')) $('recordList').scrollTop = prevRecordScroll;
  if (focused) $(focused)?.focus({ preventScroll: true });
}
function renderBody(g) {
  const bodies = g.matching ?? g.bodies;
  if (!bodies.length)
    return `<div class="bodyEmpty">${icon('lock', 22)}<strong>Body unavailable</strong>
    <p>${g.omitted.length ? esc(g.omitted[0]) : live ? 'This feed contains addresses and byte counts. HTTPS and VPN traffic stays encrypted.' : 'This record has no request body.'}</p>
    <button id="openBody">${icon('up')}Import request logs</button></div>`;
  payloadIndex = Math.max(0, Math.min(payloadIndex, bodies.length - 1));
  const body = bodies[payloadIndex];
  return `<div class="line"><strong>${esc([body.method, body.format].filter(Boolean).join(' · '))}</strong><span class="sub">${time(body.ts)}</span></div>
    <pre id="bodyText" tabindex="0">${esc(body.text)}</pre>
    <div class="line"><button id="previousBody" ${payloadIndex ? '' : 'disabled'}>Previous</button>${payloadIndex + 1} / ${bodies.length}
    <button id="nextBody" ${payloadIndex + 1 < bodies.length ? '' : 'disabled'}>Next</button></div>
    <p class="note">Common secret fields are masked. Other private values may remain. Bodies stay in this tab.</p>
    ${g.omitted.length ? '<p class="note">' + g.omitted.length + ' bodies omitted. ' + esc(g.omitted[0]) + '</p>' : ''}`;
}
function renderRecords(g) {
  const rows = g.events
    .slice()
    .sort((a, b) => b.ts - a.ts)
    .slice(0, 50);
  return `<strong>${g.events.length} ${g.events.length === 1 ? 'record' : 'records'}</strong><p class="note">Latest ${rows.length} observations · Local time</p>
    <div class="records" id="recordList">${rows.map((e) => `<div class="line"><span>${time(e.ts)}</span><small>${esc([e.proto, e.port].filter(Boolean).join(' / '))}</small><b>${size(e.bytes)}</b></div>`).join('')}</div>`;
}
$('rows').onclick = (e) => {
  const row = e.target.closest('.row');
  if (row) choose(filtered[page * perPage + Number(row.dataset.i)]);
};
$('detail').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  const r = selected;
  if (b.id === 'showThreats') return $('scanThreats').click();
  if (b.dataset.block && canBlock(r))
    return firewallLink({ kind: b.dataset.block, target: b.dataset.target, device: r.device });
  if (b.dataset.network) return browseNetwork('AS' + b.dataset.network);
  if (b.dataset.feedback) return sendFeedback(b.dataset.feedback);
  if (b.dataset.tab) {
    expanded = true;
    section = b.dataset.tab;
    draw();
    return;
  }
  if (b.id === 'closeDetail') {
    expanded = false;
    draw();
    $('workspace').scrollIntoView();
    return;
  }
  if (b.id === 'openBody') return $('import').click();
  if (b.id === 'previousBody' || b.id === 'nextBody') {
    payloadIndex += b.id === 'previousBody' ? -1 : 1;
    draw();
    $('bodyText').scrollTop = 0;
  }
  if (b.id === 'accept') {
    if (r.known || r.device.includes(',') || r.device === '*') return $('policy').click();
    savedTrust = trust = [...trust, { device: r.device, host: r.host }];
    update(true);
  }
};
async function sendFeedback(action) {
  const r = selected;
  if (!live || !r) return;
  const buttons = [...document.querySelectorAll('[data-feedback]')];
  buttons.forEach((b) => (b.disabled = true));
  const error = $('fbError');
  if (error) error.textContent = '';
  try {
    const response = await fetch('/feedback', {
      method: 'POST',
      headers: { 'X-Egress-Lens': '1', 'Content-Type': 'application/json' },
      body: JSON.stringify({ device: r.device, host: r.host, action }),
      signal: AbortSignal.timeout(5000),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || !data.ok) throw Error(data.error || 'Could not save the decision.');
    if (latest && data.decision) {
      const rest = (latest.feedback?.decisions ?? []).filter(
        (d) => d.device !== data.decision.device || d.host !== data.decision.host,
      );
      latest = { ...latest, feedback: { decisions: [...rest, data.decision] } };
    }
    if (live) draw();
  } catch (e) {
    [...document.querySelectorAll('[data-feedback]')].forEach((b) => (b.disabled = false));
    const message = $('fbError');
    if (message) message.textContent = e.message || 'Could not save the decision.';
  }
}
$('modal').addEventListener('close', () => {
  if (!$('modal').open) $('body').replaceChildren();
});
for (const id of ['search', 'status', 'device', 'order']) $(id).oninput = () => filter();
for (const id of ['prev', 'next'])
  $(id).onclick = () => {
    page += id === 'prev' ? -1 : 1;
    selected = filtered[page * perPage];
    expanded = false;
    section = view === 'payloads' ? 'Payload' : 'Overview';
    payloadIndex = 0;
    draw();
  };
function modal(title, body) {
  $('tools').hidden = true;
  $('body').innerHTML = '<h2 id="dialogTitle">' + title + '</h2>' + body + '<p role="alert" id="error"></p>';
  $('modal').showModal();
}
// Only access files selected by the user. Handles are held for this tab's lifetime.
let watcher;
function stopWatch() {
  clearTimeout(watcher?.timer);
  watcher = null;
  $('notice').hidden = true;
  $('watch').textContent = 'Watch logs';
  if (!live) $('mode').textContent = 'Imported snapshot';
}
async function refreshFiles(job) {
  const files = await Promise.all(job.handles.map((h) => h.getFile()));
  if (job !== watcher) return;
  const stamp = files.map((f) => [f.lastModified, f.size].join(':')).join(',');
  if (stamp !== job.stamp) {
    if (files.reduce((s, f) => s + f.size, 0) > 32 * 1024 * 1024) throw Error('Files exceed 32 MiB.');
    const data = await Promise.all(files.map((f) => f.text()));
    if (job !== watcher) return;
    load(data, true);
    if (!job.stamp) {
      if (payloadCount) switchView('payloads');
      $('search').value = $('status').value = $('device').value = '';
      filter();
    }
    job.stamp = stamp;
    $('mode').textContent = 'Watching logs';
    $('watch').textContent = 'Stop watching';
  }
  job.timer = setTimeout(() => refreshFiles(job).catch(watchError), 15000);
}
function watchError(e) {
  if (e.name === 'AbortError') return;
  stopWatch();
  $('notice').textContent = 'Watch stopped. ' + e.message + ' Showing the previous snapshot.';
  $('notice').hidden = false;
}
$('watch').hidden = typeof window.showOpenFilePicker !== 'function';
$('watch').onclick = async () => {
  if (watcher) {
    stopWatch();
    filter(true);
    return;
  }
  try {
    const handles = await window.showOpenFilePicker({ multiple: true });
    const job = { handles };
    watcher = job;
    await refreshFiles(job);
    if ($('modal').open) $('modal').close();
  } catch (e) {
    watchError(e);
  }
};
$('import').onclick = () => {
  modal(
    'Import traffic',
    `<p>Open a HAR export, JSON, JSON Lines, CSV or related Zeek and Suricata logs. Files stay in this tab. Maximum 32 MiB combined.</p>
    <p><b>Request bodies</b> come from HAR postData or an application log with a <code>payload</code>, <code>body</code> or <code>request_body</code> field. Use only files you have permission to inspect.</p>
    <details><summary>Log format and privacy</summary><p>Include timestamp, device, destination and optional bytes_out. Use Unix seconds or an ISO timestamp. The viewer masks common secret fields, but other sensitive text may remain. Close the tab or return to live to discard the import.</p></details>
    <input type="file" id="files" multiple aria-label="Traffic logs"><div class="actions"><button class="primary" id="run">Open files</button></div>`,
  );
  $('run').onclick = async () => {
    const files = [...$('files').files];
    if (!files.length) {
      $('error').textContent = 'Select at least one file.';
      return;
    }
    if (files.reduce((s, f) => s + f.size, 0) > 32 * 1024 * 1024) {
      $('error').textContent = 'Files exceed 32 MiB.';
      return;
    }
    const run = $('run');
    run.disabled = true;
    try {
      const data = await Promise.all(files.map((f) => f.text()));
      if (!$('modal').open || run !== $('run')) return;
      load(data);
      $('modal').close();
      $('body').replaceChildren();
    } catch (e) {
      if (run === $('run')) $('error').textContent = e.message;
    } finally {
      run.disabled = false;
    }
  };
};
$('policy').onclick = () => {
  if (live) {
    modal(
      'Live alert settings',
      '<p>Desktop alerts cover likely telemetry, six or more regularly spaced connections with unknown byte counts, and transfers of at least 5 MiB to unexpected hosts over 15 minutes. Sensitive fields and supplied data labels always trigger a warning.</p><p>Use <b>Allow</b> on the local dashboard to save a device and destination as expected.</p><p>Current rules</p><code>' +
        esc((latest?.expected || []).map((r) => r.device + ', ' + r.host).join(' · ') || 'No exceptions') +
        '</code>',
    );
    return;
  }
  modal(
    'Expected hosts',
    '<p>One exact hostname per line, or <code>device,hostname</code> for one device. These settings stay in this tab. Decisions save only in live mode. Telemetry and sensitive data signals remain visible.</p><textarea id="hosts" rows="7" aria-label="Expected hosts"></textarea><div class="actions"><button id="apply" class="primary">Apply list</button></div>',
  );
  $('hosts').value = trust.map((t) => (t.device === '*' ? '' : t.device + ',') + t.host).join('\n');
  $('apply').onclick = () => {
    try {
      trust = parseTrust($('hosts').value);
      savedTrust = trust;
      update(true);
      $('modal').close();
    } catch (e) {
      $('error').textContent = e.message;
    }
  };
};
$('method').onclick = () =>
  modal(
    'How it works',
    '<p>A small logistic classifier trained on synthetic examples scores hostname terms, timing regularity, repeated traffic, small uploads and service names. Scores of 60 or more suggest telemetry. These scores are not probabilities.</p><p><b>Labelled data</b> comes from a supplied sensitive category. <b>Sensitive field</b> means a populated URL parameter matched a name such as email. Neither proves a leak.</p><p><b>Review</b> highlights unexpected hosts seen from one device or with at least 1 MiB sent. Shared providers and routine services can trigger findings. Verify ownership independently.</p><p>Counts cover device–host pairs across the full import. A pair can have both sensitive signals and telemetry. The list shows the higher-priority finding. Exports include all pairs and their device and host names.</p><p><b>Destination reputation</b> comes from a small local map of well-known hostname suffixes with owner and purpose; a match is a hint, not proof of ownership. Local review decisions are labels. They do not change your firewall.</p><p>The chart groups sent bytes by observation time using square-root scaling. The local TCP feed groups bytes for a socket at its first observation. Gateway records can combine several connections. Imported HAR sizes measure the request body only.</p>',
  );
function download(name, content, type) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([content], { type }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
$('save').onclick = () =>
  download(
    'egress-lens.json',
    JSON.stringify(
      {
        stats: input.stats,
        results,
        networkSources: directory?.dates ?? null,
        threatScan: { ...scan, findings: scan.findings.map((f) => ({ ...f, evidence: [...f.evidence] })) },
        networks: [...activity.byIP.values()].map(
          ({ profile, hosts, devices, bytes, missing, records, first, last }) => ({
            ...profile,
            advisory: advisoryStatus(profile),
            hosts: [...hosts],
            devices: [...devices],
            bytes,
            missing,
            records,
            first,
            last,
          }),
        ),
      },
      null,
      2,
    ),
    'application/json',
  );
function leaveLive() {
  live = false;
  paused = false;
  latest = null;
  $('pairPhone').hidden =
    $('firewall').hidden =
    $('gatewayChip').hidden =
    $('warnings').hidden =
    $('pause').hidden =
      true;
  generation++;
  $('goLive').hidden = false;
  $('monitor').hidden = true;
  $('save').disabled = false;
}
let checkingSharing = false;
let gatewayState;
function showSharing(state) {
  gatewayState = state;
  const { phase, error, message, address, router } = state;
  const active = phase === 'on';
  const pending = phase === 'starting' || phase === 'stopping';
  $('sharing').hidden = false;
  $('gatewayChip').hidden = !live;
  $('gatewayLabel').textContent = error
    ? 'Gateway unavailable'
    : active
      ? 'Gateway on'
      : pending
        ? 'Gateway…'
        : 'Enable gateway';
  $('sharingState').textContent = error
    ? 'Unavailable'
    : { on: 'On · ' + address, off: 'Off', starting: 'Waiting for approval', stopping: 'Stopping' }[phase];
  $('sharingState').classList.toggle('active', active);
  $('sharingHelp').textContent =
    error ||
    (active
      ? 'Set each device’s Wi-Fi router or IPv4 gateway to ' +
        address +
        '. Keep its own IP, subnet and DNS. Restore automatic settings or ' +
        router +
        ' before stopping or putting this PC to sleep.'
      : pending
        ? phase === 'starting'
          ? 'Approve the administrator prompt on this PC.'
          : 'Restoring network settings…'
        : 'Share IPv4 through this PC (' +
          address +
          ') on trusted Wi-Fi. Any device on this network can opt in. Requires administrator approval.');
  $('sharingError').hidden = !message;
  $('sharingError').textContent = message || '';
  const button = $('sharingToggle');
  button.classList.toggle('primary', !active);
  button.disabled = pending || !!error;
  button.textContent = active
    ? 'Disable gateway'
    : pending
      ? phase === 'starting'
        ? 'Enabling…'
        : 'Disabling…'
      : 'Enable gateway';
}

async function updateSharing(change = false) {
  if (checkingSharing || location.port !== '8472' || !['127.0.0.1', 'localhost'].includes(location.hostname))
    return;
  checkingSharing = true;
  const headers = { 'X-Egress-Lens': '1' };
  const options = { headers, signal: AbortSignal.timeout(10000) };
  if (change) {
    $('sharingToggle').disabled = true;
    options.method = 'POST';
    headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(
      gatewayState.phase === 'on' ? { action: 'disable' } : { action: 'enable', key: gatewayState.key },
    );
  }
  try {
    const response = await fetch('/gateway', options);
    if (response.status === 404) {
      $('sharing').hidden = true;
      $('gatewayChip').hidden = true;
      return;
    }
    if (!response.ok) throw Error();
    showSharing(await response.json());
  } catch {
    $('sharingToggle').disabled = true;
    $('sharingError').textContent = 'Could not confirm gateway status. Checking again…';
    $('sharingError').hidden = false;
  } finally {
    checkingSharing = false;
    if (live && paused && ['starting', 'stopping'].includes(gatewayState?.phase))
      setTimeout(() => {
        if (live && paused) void updateSharing();
      }, 2000);
  }
}
$('sharingToggle').onclick = () => updateSharing(true);
function coverage(snapshot) {
  $('pairPhone').hidden = !local || snapshot.platform !== 'linux' || location.port !== '8472';
  $('firewall').hidden = snapshot.platform !== 'linux' || location.port !== '8472';
  void updateSharing();
  const {
    at,
    local: localSource,
    gateway,
    gatewayAt,
    neighbours,
    covered,
    alerts,
    notification,
    discovery,
  } = snapshot;
  const stale = gatewayAt && at - gatewayAt > 120000;
  if (!local || location.port !== '8472') {
    $('gatewayChip').hidden = false;
    $('gatewayLabel').textContent = gateway === 'Wi-Fi gateway' ? 'Gateway on' : gateway;
  }
  $('mode').textContent = snapshot.localOk ? 'Live' : 'Limited coverage';
  $('mode').classList.toggle('real', snapshot.localOk);
  $('source').textContent = localSource + '  ·  ' + gateway + (stale ? ' (no recent updates)' : '');
  $('coverage').textContent =
    covered.length +
    ' gateway sources · ' +
    discovery +
    ' · Alerts ' +
    notification.toLowerCase() +
    (snapshot.truncated ? ' · busy window truncated' : '');
  $('inventory').textContent = 'LAN cache · ' + neighbours.length;
  $('warnings').title = 'Warnings · ' + alerts.length;
  $('warnings').setAttribute('aria-label', $('warnings').title);
  $('warnings').classList.toggle('warn', !!alerts.length);
  $('recent').hidden = !alerts.length;
  if (alerts.length) {
    const a = alerts[0];
    $('recent').textContent =
      'Latest warning · ' +
      a.signal +
      ' · ' +
      a.device +
      ' → ' +
      a.host +
      ' · ' +
      new Date(a.time).toLocaleTimeString('en-GB');
  }
}
$('inventory').onclick = () => {
  if (!latest) return;
  const list = new Set([...latest.covered, ...latest.neighbours]);
  modal(
    'LAN visibility',
    '<p>The IPv4 neighbour cache includes recently seen addresses. Devices can be offline or missing. A traffic record requires a gateway or sensor feed.</p>' +
      '<div class="inventory">' +
      ([...list]
        .map(
          (ip) =>
            '<div class="line"><code>' +
            esc(ip) +
            '</code><span class="sub">' +
            (latest.covered.includes(ip) ? 'Traffic observed' : 'Cache only') +
            '</span></div>',
        )
        .join('') || 'No devices seen') +
      '</div>',
  );
};
$('warnings').onclick = () => {
  if (!latest) return;
  modal(
    'Recent warnings',
    '<p>Up to 100 warnings from the last hour, cleared when the monitor restarts. Check your devices before taking action.</p>' +
      (latest.alerts
        .map(
          (a) =>
            '<section class="block"><strong>' +
            esc(a.signal) +
            '</strong><p>' +
            esc(a.device) +
            ' → ' +
            esc(a.host) +
            '</p><small>' +
            new Date(a.time).toLocaleTimeString('en-GB') +
            '</small></section>',
        )
        .join('') || '<p>No warnings recorded for the available feeds.</p>'),
  );
};
function routerHtml(r) {
  const ports =
    r.http
      .map(
        (h) =>
          '<div class="line"><code>' +
          esc(h.scheme + '://' + r.gateway + ':' + h.port) +
          '</code><span class="sub">' +
          (h.reachable
            ? 'HTTP ' +
              esc(h.status) +
              (h.title ? ' · ' + esc(h.title) : '') +
              (h.server ? ' · ' + esc(h.server) : '') +
              (h.poweredBy ? ' · ' + esc(h.poweredBy) : '') +
              (h.certCN ? ' · cert ' + esc(h.certCN) : '') +
              (h.location ? ' · → ' + esc(h.location) : '')
            : 'unreachable') +
          '</span></div>',
      )
      .join('') || '<p class="sub">No ports probed</p>';
  const upnp = r.upnp?.found
    ? r.upnp.devices
        .map(
          (d) =>
            '<div class="line"><code>' +
            esc(d.friendlyName || d.modelName || d.location || 'device') +
            '</code><span class="sub">' +
            esc([d.manufacturer, d.modelName, d.modelNumber, d.deviceType].filter(Boolean).join(' · ')) +
            '</span></div>',
        )
        .join('')
    : '<p class="sub">No UPnP/SSDP response</p>';
  return (
    '<p>Gateway <code>' +
    esc(r.gateway) +
    '</code> · platform <strong>' +
    esc(r.fingerprint.platform) +
    '</strong> (' +
    esc(r.fingerprint.confidence) +
    ')</p>' +
    (r.fingerprint.evidence?.length
      ? '<h3>Evidence</h3><ul>' +
        r.fingerprint.evidence.map((e) => '<li>' + esc(e) + '</li>').join('') +
        '</ul>'
      : '') +
    '<h3>Admin UI</h3><div class="inventory">' +
    ports +
    '</div><h3>UPnP</h3>' +
    upnp +
    '<h3>Collector</h3><p class="sub"><code>' +
    esc((r.collector?.ip || 'unknown') + ':' + (r.collector?.port ?? 2055)) +
    '</code></p><h3>Feed · ' +
    esc(r.feed.label) +
    '</h3>' +
    (r.feed.command ? '<p class="sub"><code>' + esc(r.feed.command) + '</code></p>' : '') +
    '<ul>' +
    r.feed.steps.map((s) => '<li>' + esc(s) + '</li>').join('') +
    '</ul>' +
    (r.notes?.length ? '<p class="note">' + r.notes.map((n) => esc(n)).join(' ') + '</p>' : '')
  );
}
$('router').onclick = async () => {
  const btn = $('router');
  btn.disabled = true;
  modal('Router probe', '<p>Probing gateway…</p>');
  try {
    const response = await fetch('/router', {
      headers: { 'X-Egress-Lens': '1' },
      cache: 'no-store',
      signal: AbortSignal.timeout(15000),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw Error(data.error || 'Router probe failed (' + response.status + ')');
    modal('Router probe', routerHtml(data));
  } catch (e) {
    modal('Router probe', '<p class="sub">' + esc(e?.message || 'Router probe failed') + '</p>');
  } finally {
    btn.disabled = false;
  }
};
async function poll(token) {
  try {
    const response = await fetch('./live', {
      headers: { 'X-Egress-Lens': '1' },
      cache: 'no-store',
      signal: AbortSignal.timeout(5000),
    });
    if (meshSession && [401, 403].includes(response.status)) {
      document.body.replaceChildren();
      location.replace(location.pathname);
      return;
    }
    if (!response.ok) throw Error();
    const state = await response.json();
    if (token !== generation || paused) return;
    if (Date.now() - state.at > 15000) throw Error();
    const keep = !!latest;
    latest = state;
    trust = state.expected;
    input = { flows: state.flows, stats: { read: state.flows.length } };
    $('save').disabled = false;
    $('notice').hidden = true;
    coverage(state);
    renderInput(keep);
  } catch {
    if (token !== generation || paused) return;
    $('mode').textContent = 'Disconnected';
    $('mode').classList.remove('real');
    $('notice').textContent =
      'Live monitor unavailable. ' +
      (latest ? 'Showing the last snapshot. ' : '') +
      'Retrying automatically.';
    $('notice').hidden = false;
  }
  if (token === generation) setTimeout(() => poll(token), 2000);
}
function startLive() {
  stopWatch();
  live = true;
  paused = false;
  $('pause').innerHTML = icon('pause');
  $('pause').title = 'Pause updates';
  $('pause').setAttribute('aria-label', 'Pause updates');
  $('pause').hidden = $('warnings').hidden = false;
  latest = null;
  generation++;
  $('goLive').hidden = true;

  $('monitor').hidden = false;
  $('save').disabled = true;
  $('mode').textContent = 'Connecting';
  $('dates').textContent = '';
  $('source').textContent = 'Checking live coverage…';
  $('coverage').textContent = '';
  $('recent').hidden = true;
  input = { flows: [], stats: {} };
  trust = [];
  renderInput(false);
  switchView('traffic');
  poll(generation);
}
$('pause').onclick = () => {
  if (!live) return;
  paused = !paused;
  generation++;
  $('pause').innerHTML = icon(paused ? 'play' : 'pause');
  $('pause').title = paused ? 'Resume updates' : 'Pause updates';
  $('pause').setAttribute('aria-label', $('pause').title);
  $('mode').textContent = paused ? 'Paused' : 'Connecting';
  $('mode').classList.remove('real');
  if (!paused) poll(generation);
};
$('goLive').onclick = startLive;
startLive();
void loadDirectory();
