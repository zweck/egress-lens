// Optional Linux-only front end. Leave the collector and its alert history alone.
import { Pairing, protect } from './pairing.js';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createServer, request } from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { networkInterfaces } from 'node:os';
import { isIPv4 } from 'node:net';
import { pathToFileURL } from 'node:url';

const port = 8472;
const assets = new Set([
  '/',
  '/style.css',
  '/app.js',
  '/parse.js',
  '/model.js',
  '/features.js',
  '/reputation.js',
  '/reputation-data.js',
  '/live',
]);
const meshIP = (ip) =>
  isIPv4(ip) && ip.startsWith('100.') && +ip.split('.')[1] >= 64 && +ip.split('.')[1] < 128;

// Only allow our own account's peers with permission to connect in this direction.
export function accessList(text, addresses, pins = new Set()) {
  let section = '',
    name = '',
    ip = '',
    peer = '',
    identity = '',
    allowed = false;
  const peers = new Set();
  const identities = new Map();
  const eligible = new Set();
  function finish() {
    if (section === 'own' && allowed && meshIP(peer) && identity) {
      const fingerprint = createHash('sha256').update(identity).digest('hex');
      eligible.add(fingerprint);
      if (pins.has(fingerprint)) {
        peers.add(peer);
        identities.set(peer, fingerprint);
      }
    }
    identity = '';
    peer = '';
    allowed = false;
  }
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === 'This device:') {
      finish();
      section = 'self';
    } else if (line === 'Local Peers:') {
      finish();
      section = 'own';
    } else if (line === 'External Peers:') {
      finish();
      break;
    } else if (line.startsWith('Hostname:')) {
      finish();
      if (section === 'self') name = line.slice(9).trim().toLowerCase();
    } else if (line.startsWith('IP:')) {
      if (section === 'self') ip = line.slice(3).trim();
      else if (section === 'own') peer = line.slice(3).trim();
    } else if (section === 'own' && line.startsWith('Public Key:')) {
      identity = line.slice('Public Key:'.length).trim();
    } else if (section === 'own' && line === 'Allow Incoming Traffic: enabled') allowed = true;
  }
  finish();
  if (!meshIP(ip) || !addresses.includes(ip) || !/^[-a-z0-9.]+\.nord$/.test(name))
    throw Error('Meshnet unavailable');
  peers.add(ip);
  return { ip, peers, identities, eligible, hosts: new Set([ip + ':' + port, name + ':' + port]) };
}

export function permitted(acl, req) {
  const h = req.headers;
  return (
    !!acl &&
    acl.peers.has(req.socket.remoteAddress) &&
    acl.hosts.has(h.host) &&
    (!h.origin || h.origin === 'http://' + h.host) &&
    (req.method === 'GET' || req.method === 'HEAD') &&
    assets.has(req.url) &&
    (req.url !== '/live' ||
      (h['x-egress-lens'] === '1' &&
        (!h['sec-fetch-site'] || ['same-origin', 'none'].includes(h['sec-fetch-site']))))
  );
}

export function bridge(current, pairing = Pairing.open()) {
  return createServer(
    { maxHeaderSize: 8192, requestTimeout: 10000 },
    protect(current, port, pairing, (req, res) => {
      if (!permitted(current(), req)) return res.writeHead(403).end();
      const upstream = request(
        {
          hostname: '127.0.0.1',
          port,
          method: req.method,
          path: req.url,
          headers:
            req.url === '/live'
              ? {
                  'X-Egress-Lens': '1',
                  ...(req.headers['accept-encoding']
                    ? { 'Accept-Encoding': req.headers['accept-encoding'] }
                    : {}),
                }
              : {},
          timeout: 6000,
        },
        (response) => {
          res.writeHead(response.statusCode, response.headers);
          response.on('error', () => res.destroy());
          response.pipe(res);
        },
      );
      upstream.on('timeout', () => upstream.destroy());
      upstream.on('error', () => {
        if (!res.headersSent) res.writeHead(503);
        res.end();
      });
      res.on('close', () => upstream.destroy());
      upstream.end();
    }),
  );
}

export async function listenMesh(listenPort, factory) {
  let acl = null,
    listener;
  async function refresh() {
    try {
      const { stdout } = await promisify(execFile)('/usr/bin/nordvpn', ['meshnet', 'peer', 'list'], {
        timeout: 5000,
        env: { ...process.env, LC_ALL: 'C', NO_COLOR: '1' },
      });
      const pins = JSON.parse(await readFile(new URL('../private/mesh-peers.json', import.meta.url), 'utf8'));
      if (!Array.isArray(pins) || !pins.length || !pins.every((p) => /^[a-f0-9]{64}$/.test(p)))
        throw Error('Invalid Meshnet pins');
      const next = accessList(
        stdout,
        (networkInterfaces().nordlynx || []).map((entry) => entry.address),
        new Set(pins),
      );
      if (!listener || acl?.ip !== next.ip) {
        if (listener) {
          listener.close();
          listener.closeAllConnections();
        }
        listener = factory(() => acl);
        listener.on('error', () => {
          console.error('Meshnet bind failed');
          acl = null;
          listener = null;
        });
        listener.listen(listenPort, next.ip, () => console.log('Egress Lens Meshnet listener ready'));
      }
      acl = next;
    } catch {
      acl = null;
      if (listener) {
        listener.close();
        listener.closeAllConnections();
        listener = null;
      }
    }
    setTimeout(refresh, 30000);
  }
  await refresh();
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const pairing = Pairing.open();
  await listenMesh(port, (current) => bridge(current, pairing));
}
