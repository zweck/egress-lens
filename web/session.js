const form = document.getElementById('pairBrowser');
async function session(action, code) {
  const response = await fetch('./session', {
    method: 'POST',
    cache: 'no-store',
    headers: { 'X-Egress-Lens': '1', 'Content-Type': 'application/json' },
    body: JSON.stringify({ action, code }),
    signal: AbortSignal.timeout(8000),
  });
  if (!form && [401, 403].includes(response.status)) lock();
  const data = await response.json();
  if (!response.ok) throw Error(data.error || 'Session unavailable.');
  return data;
}
function lock() {
  document.body.replaceChildren();
  location.replace(location.pathname);
}
if (form) {
  form.onsubmit = async (event) => {
    event.preventDefault();
    const problem = document.getElementById('problem'),
      button = form.querySelector('button');
    problem.textContent = '';
    button.disabled = true;
    try {
      await session('login', document.getElementById('code').value);
      await session('status');
      location.reload();
    } catch (e) {
      problem.textContent = e.message;
    } finally {
      button.disabled = false;
    }
  };
} else {
  const logout = document.getElementById('logout');
  logout.hidden = false;
  logout.onclick = async () => {
    try {
      await session('logout');
      lock();
    } catch {
      alert('Sign out failed. Retry or revoke access from the PC.');
    }
  };
  async function check() {
    if (document.hidden) return;
    try {
      const { expires } = await session('status');
      logout.title = 'Paired until ' + new Date(expires).toLocaleString();
      const label = document.getElementById('pairedUntil');
      if (label) label.textContent = logout.title;
    } catch {
      // Offline devices must revalidate before reopening a previously hidden tab.
      if (document.body.hidden) lock();
      return;
    }
    document.body.hidden = false;
  }
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) document.body.hidden = true;
    else check();
  });
  window.addEventListener('pageshow', check);
  window.addEventListener('pagehide', () => {
    document.body.hidden = true;
  });
  setInterval(check, 10000);
  check();
}
