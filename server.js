import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { startMonitor } from './live/monitor.js';
import { encodeLive } from './live/http.js';
import { probeRouter } from './live/router.js';

const port = Number(process.env.PASEO_PORT || process.env.PORT || 8472);
const assets = new Map(
  Object.entries({
    '/': 'index.html',
    '/app.js': 'app.js',
    '/style.css': 'style.css',
    '/model.js': 'model.js',
    '/features.js': 'features.js',
    '/parse.js': 'parse.js',
    '/reputation.js': 'reputation.js',
  }),
);
const mime = { js: 'text/javascript', css: 'text/css', html: 'text/html' };
if (!Number.isInteger(port) || port < 0 || port > 65535) throw Error('Invalid PORT');
const hosts = new Set();
let monitor = null;
let primary = false;
// Router probe: cached 60 s with single-flight so concurrent requests share one probe.
let routerCache = null;
function routerProbe() {
  const now = Date.now();
  if (routerCache && now - routerCache.at < 60000) return routerCache.promise;
  const entry = { at: now, promise: probeRouter() };
  routerCache = entry;
  entry.promise.catch(() => {
    if (routerCache === entry) routerCache = null;
  });
  return entry.promise;
}
// One monitor per machine by default. A Paseo dashboard reuses the user's
// running monitor through loopback or hosts its own if launched standalone.
async function primaryState() {
  const response = await fetch('http://127.0.0.1:8472/live', {
    headers: { 'X-Egress-Lens': '1' },
    signal: AbortSignal.timeout(1500),
    redirect: 'error',
  });
  if (!response.ok || response.headers.get('X-Egress-Lens') !== '1') throw Error('No primary monitor');
  return response.json();
}
function fail(res, status, message) {
  res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify({ error: message }));
}
function readBody(req, limit = 2048) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0,
      over = false;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) {
        over = true;
        chunks.length = 0;
        return;
      }
      if (!over) chunks.push(chunk);
    });
    req.on('end', () =>
      over ? reject(Object.assign(Error('Request body too large'), { status: 413 })) : resolve(Buffer.concat(chunks)),
    );
    req.on('error', () => reject(Object.assign(Error('Request failed'), { status: 400 })));
  });
}
async function feedback(req, res) {
  if (
    req.headers['x-egress-lens'] !== '1' ||
    !String(req.headers['content-type'] ?? '')
      .toLowerCase()
      .startsWith('application/json') ||
    (req.headers['sec-fetch-site'] &&
      req.headers['sec-fetch-site'] !== 'same-origin' &&
      req.headers['sec-fetch-site'] !== 'none')
  )
    return fail(res, 403, 'Forbidden');
  let raw;
  try {
    raw = await readBody(req, 2048);
  } catch (e) {
    return fail(res, e.status || 400, e.message);
  }
  let decision;
  try {
    decision = JSON.parse(raw.toString('utf8'));
  } catch {
    return fail(res, 400, 'Invalid JSON');
  }
  if (primary) {
    try {
      const response = await fetch('http://127.0.0.1:8472/feedback', {
        method: 'POST',
        headers: { 'X-Egress-Lens': '1', 'Content-Type': req.headers['content-type'] },
        body: raw,
        signal: AbortSignal.timeout(5000),
        redirect: 'error',
      });
      const text = await response.text();
      res
        .writeHead(response.status, { 'Content-Type': 'application/json' })
        .end(text);
    } catch {
      fail(res, 503, 'Primary monitor unavailable');
    }
    return;
  }
  if (!monitor) return fail(res, 503, 'Monitor unavailable');
  try {
    const stored = await monitor.recordFeedback(decision);
    res
      .writeHead(200, { 'Content-Type': 'application/json' })
      .end(JSON.stringify({ ok: true, decision: stored }));
  } catch (e) {
    fail(res, 400, e.message);
  }
}
async function gateway(req, res) {
  if (!monitor?.sharing) return fail(res, 404, 'Gateway unavailable');
  if (req.headers['x-egress-lens'] !== '1' || req.headers['sec-fetch-site'] !== 'same-origin')
    return fail(res, 403, 'Forbidden');
  try {
    let status;
    if (req.method === 'POST') {
      if (req.headers.origin !== 'http://' + req.headers.host ||
          req.headers['content-type'] !== 'application/json') return fail(res, 403, 'Forbidden');
      const request = JSON.parse((await readBody(req)).toString('utf8'));
      if (!['enable', 'disable'].includes(request?.action)) return fail(res, 400, 'Invalid action');
      status = await monitor.sharing.change(request);
    } else if (req.method === 'GET') status = await monitor.sharing.status();
    else return fail(res, 405, 'Unsupported method');
    res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(status));
  } catch (error) {
    if (error instanceof SyntaxError) return fail(res, 400, 'Invalid JSON');
    return fail(res, error.status || 409, 'Gateway status changed. Refresh and try again.');
  }
}
const server = createServer(async (req, res) => {
  const host = req.headers.host;
  if (!hosts.has(host) || (req.headers.origin && req.headers.origin !== 'http://' + host)) {
    if (req.method === 'POST' && req.url === '/feedback')
      return res
        .writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' })
        .end(JSON.stringify({ error: 'Forbidden origin' }));
    return res.writeHead(403).end();
  }
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  );
  if (req.url === '/gateway') return gateway(req, res);
  if (req.method === 'POST') {
    if (req.url !== '/feedback') return res.writeHead(405).end();
    return feedback(req, res);
  }
  if (!['GET', 'HEAD'].includes(req.method)) return res.writeHead(405).end();
  try {
    if (req.url === '/live') {
      if (
        req.headers['x-egress-lens'] !== '1' ||
        (req.headers['sec-fetch-site'] &&
          req.headers['sec-fetch-site'] !== 'same-origin' &&
          req.headers['sec-fetch-site'] !== 'none')
      )
        return res.writeHead(403).end();
      const data = primary ? await primaryState() : (monitor?.getState?.() ?? null);
      if (!data) return res.writeHead(503).end();
      const encoded = encodeLive(JSON.stringify(data), req.headers['accept-encoding']);
      return res
        .writeHead(200, { 'Content-Type': 'application/json', 'X-Egress-Lens': '1', ...encoded.headers })
        .end(encoded.body);
    }
    if (req.url === '/router') {
      if (req.method !== 'GET') return res.writeHead(405).end();
      if (
        req.headers['x-egress-lens'] !== '1' ||
        (req.headers['sec-fetch-site'] &&
          req.headers['sec-fetch-site'] !== 'same-origin' &&
          req.headers['sec-fetch-site'] !== 'none')
      )
        return res.writeHead(403).end();
      try {
        const report = await routerProbe();
        return res
          .writeHead(200, { 'Content-Type': 'application/json', 'X-Egress-Lens': '1' })
          .end(JSON.stringify(report));
      } catch (e) {
        const message = String(e?.message || 'Router probe failed');
        return fail(res, /No private default gateway/.test(message) ? 503 : 502, message);
      }
    }
    // Serve this one generated public dataset explicitly. No symlinks or
    // user-controlled paths into the private directory are needed.
    if (req.url === '/reputation-data.js') {
      try {
        const bytes = await readFile(new URL('./private/networks.js', import.meta.url));
        return res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': bytes.length }).end(bytes);
      } catch (error) {
        if (error.code === 'ENOENT') return res.writeHead(204).end();
        throw error;
      }
    }
    const name = assets.get(req.url);
    if (!name) return res.writeHead(404).end();
    const data = await readFile(new URL('./web/' + name, import.meta.url));
    res.writeHead(200, { 'Content-Type': mime[name.split('.').pop()] + '; charset=utf-8' }).end(data);
  } catch {
    res.writeHead(503).end();
  }
});
server.on('error', (error) => {
  console.error(error.code === 'EADDRINUSE'
    ? 'Dashboard port ' + port + ' is in use. Stop the other instance or set PORT.'
    : 'Dashboard failed to start. ' + error.message);
  process.exit(1);
});
server.listen(port, '127.0.0.1', async () => {
  const bound = server.address().port;
  hosts.add('127.0.0.1:' + bound);
  hosts.add('localhost:' + bound);
  if (port !== 8472 && process.env.PASEO_PORT) {
    try {
      await primaryState();
      primary = true;
    } catch {}
  }
  if (!primary) monitor = await startMonitor(port === 8472);
  console.log('Egress Lens  http://127.0.0.1:' + bound);
});
