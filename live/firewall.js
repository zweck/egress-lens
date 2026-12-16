import { Pairing, protect } from './pairing.js';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { listenMesh } from './mesh.js';
import { Firewall } from './firewall-controller.js';
import { RuleError } from './firewall-rules.js';

const port = 8473;
const pages = new Map([
  ['/', ['firewall.html', 'text/html']],
  ['/firewall.js', ['firewall.js', 'text/javascript']],
  ['/firewall.css', ['firewall.css', 'text/css']],
  ['/style.css', ['style.css', 'text/css']],
]);
export function consoleServer(controller, pairing, mesh) {
  const local = !mesh;
  const handle = async (req, res, authorized) => {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    );
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    const json = (status, data) =>
      res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(data));
    const reject = () => json(403, { error: 'Access denied.' });
    const h = req.headers;
    if (
      local &&
      (!['127.0.0.1:8473', 'localhost:8473'].includes(h.host) || req.socket.remoteAddress !== '127.0.0.1')
    )
      return reject();
    const origin = 'http://' + h.host;
    if (h.origin && h.origin !== origin) return reject();
    try {
      if (req.method === 'GET' && pages.has(req.url)) {
        const [file, type] = pages.get(req.url);
        const data = await readFile(new URL('../web/' + file, import.meta.url));
        return res.writeHead(200, { 'Content-Type': type + '; charset=utf-8' }).end(data);
      }
      if (
        req.url !== '/api' ||
        req.method !== 'POST' ||
        h.origin !== origin ||
        h['content-type'] !== 'application/json' ||
        h['x-egress-lens'] !== '1' ||
        (h['sec-fetch-site'] && h['sec-fetch-site'] !== 'same-origin')
      )
        return reject();
      let raw = '';
      req.setEncoding('utf8');
      for await (const chunk of req) {
        raw += chunk;
        if (raw.length > 4096) return json(413, { error: 'Request too large.' });
      }
      const body = JSON.parse(raw);
      if (!body || typeof body.action !== 'string') return reject();
      const { action } = body;
      if (!local && (!authorized() || !['state', 'add', 'remove'].includes(action))) return reject();
      if (local && action === 'pair') return json(200, { code: pairing.generate() });
      if (local && action === 'revoke') pairing.revoke();
      if (action !== 'state' && action !== 'revoke') {
        await controller.refresh();
        if (!local && !authorized()) return reject();
        controller.change(body, local);
      }
      return json(200, { ...controller.state(), local, ...(local ? { pairing: pairing.summary() } : {}) });
    } catch (err) {
      if (err instanceof RuleError) return json(400, { error: err.message });
      if (err instanceof SyntaxError) return json(400, { error: 'Invalid JSON.' });
      json(500, { error: 'Firewall update failed. Check the local service and file permissions.' });
    }
  };
  return createServer(
    { maxHeaderSize: 8192, requestTimeout: 10000 },
    local ? handle : protect(mesh, port, pairing, handle),
  );
}

async function run() {
  if (process.platform !== 'linux') throw Error('Gateway filtering requires Linux.');
  const controller = new Firewall();
  const pairing = Pairing.open();
  const tick = async () => {
    try {
      await controller.refresh();
      controller.maintain();
    } catch {
      controller.message = 'Could not refresh saved rules. Check local files and the network directory.';
    }
    setTimeout(tick, 2500);
  };
  await tick();
  consoleServer(controller, pairing).listen(port, '127.0.0.1', () =>
    console.log('Firewall console http://127.0.0.1:8473/'),
  );
  await listenMesh(port, (current) => consoleServer(controller, pairing, current));
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await run();
