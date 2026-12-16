// Read-only LAN router probe. Finds the default gateway, fingerprints its admin
// UI and SSDP/UPnP description, and suggests how to enable a NetFlow export.
// No router settings are changed, no credentials are sent or guessed, no UPnP
// SOAP actions are invoked, and only LAN addresses are contacted.
import { readFile } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createSocket } from 'node:dgram';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { gunzipSync, inflateSync, brotliDecompressSync } from 'node:zlib';
import { isIP } from 'node:net';
import { hostName, internal } from '../web/parse.js';
import { lanAddresses } from './platform.js';

const exec = promisify(execFile);
const MAX_BODY = 64 * 1024;
const SSDP_ADDR = '239.255.255.250';
const SSDP_PORT = 1900;
const READ_ONLY_NOTE = 'Read-only probe. No router settings were changed, no credentials were used.';

export function parseLinuxRoute(text) {
  for (const line of String(text ?? '').split(/\r?\n/)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 8 || f[1] !== '00000000') continue;
    const flags = parseInt(f[3], 16);
    if (Number.isNaN(flags) || !(flags & 0x2)) continue;
    const gw = f[2];
    if (!/^[0-9a-fA-F]{8}$/.test(gw)) continue;
    const bytes = [0, 2, 4, 6].map((i) => parseInt(gw.slice(i, i + 2), 16));
    return bytes.reverse().join('.');
  }
  return null;
}

export function parseMacRoute(text) {
  const m = String(text ?? '').match(/^\s*gateway:\s*(\d+\.\d+\.\d+\.\d+)/m);
  return m ? m[1] : null;
}

export function parseWindowsRoute(text) {
  const line = String(text ?? '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .find(Boolean);
  return line && isIP(line) === 4 ? line : null;
}

// Only private/LAN gateways are probed. Loopback is permitted for tests only.
export function validateGateway(ip, { allowLoopback = false } = {}) {
  if (typeof ip !== 'string' || isIP(ip) !== 4) return null;
  if (ip === '0.0.0.0' || ip === '255.255.255.255') return null;
  if (ip.startsWith('127.')) return allowLoopback ? ip : null;
  if (!internal(ip)) return null;
  return ip;
}

export async function defaultGateway() {
  try {
    let raw;
    if (process.platform === 'linux') raw = parseLinuxRoute(await readFile('/proc/net/route', 'utf8'));
    else if (process.platform === 'darwin') {
      let out;
      try {
        out = (await exec('/sbin/route', ['-n', 'get', 'default'], { timeout: 5000, windowsHide: true })).stdout;
      } catch {
        out = (await exec('route', ['-n', 'get', 'default'], { timeout: 5000, windowsHide: true })).stdout;
      }
      raw = parseMacRoute(out);
    } else if (process.platform === 'win32')
      raw = parseWindowsRoute(
        (
          await exec(
            'powershell.exe',
            [
              '-NoProfile',
              '-NonInteractive',
              '-Command',
              "Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty NextHop",
            ],
            { timeout: 5000, windowsHide: true },
          )
        ).stdout,
      );
    else return null;
    return validateGateway(raw);
  } catch {
    return null;
  }
}

const ipv4 = (s) => s.split('.').reduce((n, v) => (n << 8) | Number(v), 0);

export function collectorAddress(gateway) {
  if (typeof gateway !== 'string' || isIP(gateway) !== 4 || gateway.startsWith('127.')) return null;
  const g = ipv4(gateway);
  for (const { address, netmask } of lanAddresses()) {
    const mask = ipv4(netmask);
    if (((ipv4(address) ^ g) & mask) === 0) return address;
  }
  return null;
}

function classifyText(html, upnp) {
  const parts = [];
  for (const h of html) {
    if (!h.reachable) continue;
    if (h.title) parts.push(['title', h.title]);
    if (h.server) parts.push(['server', h.server]);
    if (h.poweredBy) parts.push(['x-powered-by', h.poweredBy]);
    if (h.certCN) parts.push(['tls cert', h.certCN]);
    if (h.certIssuer) parts.push(['tls cert', h.certIssuer]);
    if (h.body) parts.push(['body', h.body]);
  }
  for (const d of upnp?.devices ?? []) {
    for (const k of ['friendlyName', 'manufacturer', 'modelName', 'modelNumber', 'deviceType'])
      if (d[k]) parts.push(['upnp ' + k, d[k]]);
  }
  return parts;
}

export function classifyRouter({ http = [], upnp = null } = {}) {
  const parts = classifyText(http, upnp);
  const hit = (re) => {
    const out = [];
    for (const [source, value] of parts) {
      if (re.test(value)) out.push(source + ': ' + value.slice(0, 80));
    }
    return out;
  };
  const rules = [
    ['openwrt', [/luci/i, /openwrt/i, /luci-static/i]],
    ['opnsense', [/opnsense/i]],
    ['pfsense', [/pfsense/i]],
    ['unifi', [/unifi/i, /ubiquiti/i, /ubnt/i]],
    ['tplink', [/tplinkwifi\.net/i, /tp-link/i, /archer/i, /deco/i, /tl-/i]],
  ];
  for (const [platform, tests] of rules) {
    const evidence = [];
    for (const t of tests) {
      for (const e of hit(t)) if (!evidence.includes(e)) evidence.push(e);
    }
    if (platform === 'openwrt') {
      for (const h of http) {
        if (h.reachable && /uhttpd/i.test(h.server ?? '') && !evidence.some((e) => e.startsWith('server:')))
          evidence.push('server: ' + h.server.slice(0, 80));
      }
    }
    if (evidence.length) {
      const confidence =
        evidence.length >= 2 ||
        evidence.some(
          (e) =>
            (platform === 'openwrt' && /^(title|body):/i.test(e)) ||
            (platform === 'openwrt' && /uhttpd/i.test(e)),
        )
          ? 'high'
          : 'medium';
      return { platform, confidence, evidence: evidence.slice(0, 6) };
    }
  }
  if (http.some((h) => h.reachable)) return { platform: 'generic', confidence: 'low', evidence: [] };
  return { platform: 'unknown', confidence: 'low', evidence: [] };
}

export function feedFor(platform, collector, gateway) {
  const dest = collector?.ip ? collector.ip + ':2055' : 'this computer:2055';
  const gw = gateway ?? '<gateway>';
  const col = collector?.ip ?? '<collector>';
  const base = { kind: 'netflow-v5' };
  if (platform === 'openwrt')
    return {
      ...base,
      configurable: 'ssh',
      adapter: 'openwrt',
      label: 'OpenWrt (SSH)',
      command: `node router.js configure openwrt --host=${gw} --user=root --collector=${col}`,
      steps: [
        'Install the softflowd package on the router (opkg update && opkg install softflowd).',
        `Configure softflowd to export NetFlow v5 to ${dest}.`,
        `Start softflowd on the LAN interface and enable it at boot; Egress Lens listens on port 2055.`,
      ],
    };
  if (platform === 'opnsense')
    return {
      ...base,
      configurable: 'api',
      adapter: 'opnsense',
      label: 'OPNsense API',
      command: `OPNSENSE_API_KEY=<key> OPNSENSE_API_SECRET=<secret> node router.js configure opnsense --host=${gw} --collector=${col}`,
      steps: [
        'In OPNsense, use Reporting → NetFlow → Settings to enable NetFlow capture (v5).',
        `Set the collector destination to ${dest} on port 2055.`,
        'Create an API key with NetFlow read access for the planned Egress Lens adapter.',
      ],
    };
  if (platform === 'tplink')
    return {
      ...base,
      configurable: 'none',
      adapter: null,
      label: 'TP-Link consumer router',
      steps: [
        'This router has no NetFlow/IPFIX export.',
        'Use an OpenWrt/OPNsense gateway or run Egress Lens on a Linux gateway to see other devices.',
        `If the router is later flashed with OpenWrt, export NetFlow v5 to ${dest}.`,
      ],
    };
  if (platform === 'pfsense')
    return {
      ...base,
      configurable: 'manual',
      adapter: 'pfsense',
      label: 'pfSense (manual)',
      steps: [
        'pfSense Plus 24.03+: enable Firewall → Packet Flow Data and export NetFlow v5.',
        `Point the flow export at ${dest}, port 2055.`,
        'Older pfSense: install the softflowd package and export NetFlow v5 to the same collector.',
        'No automated adapter is planned for pfSense yet; these steps are manual.',
      ],
    };
  if (platform === 'unifi')
    return {
      ...base,
      configurable: 'manual',
      adapter: null,
      label: 'UniFi gateway (manual check)',
      steps: [
        'Check the UniFi admin UI for NetFlow/IPFIX export settings and point them at ' + dest + '.',
        'If the gateway has no flow export, run Egress Lens on the gateway (e.g. a Linux host / OpenWrt device behind it) to observe LAN traffic.',
      ],
    };
  if (platform === 'generic')
    return {
      ...base,
      configurable: 'manual',
      adapter: null,
      label: 'Generic router (manual check)',
      steps: [
        'Check the router admin UI for NetFlow/IPFIX export settings and point them at ' + dest + '.',
        'If the router has no flow export, run Egress Lens on the gateway or install OpenWrt on a device that sees LAN traffic.',
      ],
    };
  return {
    ...base,
    configurable: 'none',
    adapter: null,
    label: 'No router identified',
    steps: [
      'No admin UI or UPnP device was reached, so flow export could not be assessed.',
      'If the router has a NetFlow/IPFIX export option, point it at ' + dest + '.',
      'Alternatively run Egress Lens on the gateway or on a Linux/OpenWrt device behind it.',
    ],
  };
}

// Minimal HTTP(S) GET with a body cap. Never follows redirects. Never rejects.
function fetchBounded({ host, port, secure, path = '/', timeoutMs, maxBytes = MAX_BODY, headers = {} }) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (value) => {
      if (done) return;
      done = true;
      try {
        req.destroy();
      } catch {}
      resolve(value);
    };
    let req;
    try {
      const options = {
        host,
        port,
        path,
        method: 'GET',
        headers,
        signal: AbortSignal.timeout(timeoutMs),
      };
      if (secure) options.rejectUnauthorized = false;
      req = (secure ? httpsRequest : httpRequest)(options, (res) => {
        const chunks = [];
        let size = 0;
        // Capture the peer certificate while the socket is alive: after a
        // Connection: close response ends, getPeerCertificate() can return {}.
        let cert;
        if (secure) {
          try {
            const raw = req.socket?.getPeerCertificate?.();
            if (raw && Object.keys(raw).length) cert = raw;
          } catch {}
        }
        const result = () => {
          let body = Buffer.concat(chunks);
          const encoding = String(res.headers['content-encoding'] ?? '').toLowerCase();
          try {
            if (encoding.includes('gzip')) body = gunzipSync(body, { maxOutputLength: 256 * 1024 });
            else if (encoding.includes('deflate')) body = inflateSync(body, { maxOutputLength: 256 * 1024 });
            else if (encoding.includes('br')) body = brotliDecompressSync(body, { maxOutputLength: 256 * 1024 });
          } catch {}
          return {
            status: res.statusCode,
            headers: res.headers,
            body: body.toString('utf8'),
            cert,
          };
        };
        res.on('data', (chunk) => {
          if (size + chunk.length > maxBytes) {
            chunks.push(chunk.subarray(0, maxBytes - size));
            size = maxBytes;
            res.destroy();
            finish(result());
            return;
          }
          chunks.push(chunk);
          size += chunk.length;
        });
        res.on('end', () => finish(result()));
        res.on('error', () => finish(null));
      });
      req.on('error', () => finish(null));
      req.on('timeout', () => finish(null));
      req.end();
    } catch {
      finish(null);
    }
  });
}

function extractTitle(html) {
  if (!html) return undefined;
  const m = String(html).match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (!m) return undefined;
  const title = m[1]
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 120);
  return title || undefined;
}

function certString(value) {
  if (value === undefined || value === null) return undefined;
  const s = (Array.isArray(value) ? value.join(', ') : String(value))
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .trim()
    .slice(0, 120);
  return s || undefined;
}

// Sanitised subject/issuer common names from a TLS peer certificate.
export function certCommonNames(cert) {
  const out = {};
  if (!cert || typeof cert !== 'object') return out;
  const cn = certString(cert.subject?.CN);
  const issuer = certString(cert.issuer?.CN);
  if (cn) out.certCN = cn;
  if (issuer) out.certIssuer = issuer;
  return out;
}

// Target of a <meta http-equiv="refresh" content="0; URL=/..."> tag, if any.
export function extractRefreshTarget(html) {
  const tag = String(html ?? '').match(/<meta\b[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*>/i);
  if (!tag) return undefined;
  const c = tag[0].match(/content\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
  const content = c ? (c[1] ?? c[2] ?? c[3] ?? '') : '';
  const u = content.match(/url\s*=\s*([^;]+)/i);
  if (!u) return undefined;
  const target = u[1].trim().replace(/^["']|["']$/g, '');
  return target || undefined;
}

// Resolve a redirect/refresh target only when it stays on the same gateway
// host, port and scheme. Anything off-host returns null and is never fetched.
function sameHostPath(target, { host, port, scheme }) {
  let url;
  try {
    url = new URL(target, `${scheme}://${host}:${port}/`);
  } catch {
    return null;
  }
  const urlPort = Number(url.port) || (url.protocol === 'https:' ? 443 : 80);
  if (url.protocol !== scheme + ':' || url.hostname !== host || urlPort !== port) return null;
  return url.pathname + url.search;
}

export function parseSsdpResponse(text) {
  const out = {};
  for (const line of String(text ?? '').split(/\r?\n/)) {
    const i = line.indexOf(':');
    if (i < 1) continue;
    const key = line.slice(0, i).trim().toUpperCase();
    const value = line.slice(i + 1).trim();
    if (key && value && !(key in out)) out[key] = value;
  }
  return out;
}

function xmlValue(xml, tag) {
  const m = String(xml ?? '').match(new RegExp('<' + tag + '[^>]*>([\\s\\S]*?)</' + tag + '>', 'i'));
  if (!m) return undefined;
  const v = m[1]
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/gi, '$1')
    .replace(/<[^>]+>/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 200);
  return v || undefined;
}

export function parseDescriptionXml(xml) {
  const device = {
    friendlyName: xmlValue(xml, 'friendlyName'),
    manufacturer: xmlValue(xml, 'manufacturer'),
    modelName: xmlValue(xml, 'modelName'),
    modelNumber: xmlValue(xml, 'modelNumber'),
    deviceType: xmlValue(xml, 'deviceType'),
  };
  for (const k of Object.keys(device)) if (device[k] === undefined) delete device[k];
  return device;
}

function ssdpSearch({ timeoutMs }) {
  return new Promise((resolve) => {
    const locations = [];
    let sock;
    const timer = setTimeout(done, timeoutMs);
    function done() {
      clearTimeout(timer);
      try {
        sock?.close();
      } catch {}
      resolve([...new Set(locations)]);
    }
    try {
      sock = createSocket({ type: 'udp4', reuseAddr: true });
      sock.on('error', done);
      sock.on('message', (buf) => {
        const headers = parseSsdpResponse(buf.toString('utf8'));
        if (headers.LOCATION && locations.length < 32) locations.push(headers.LOCATION);
      });
      sock.bind(0, () => {
        const msg = Buffer.from(
          'M-SEARCH * HTTP/1.1\r\n' +
            'HOST: ' +
            SSDP_ADDR +
            ':' +
            SSDP_PORT +
            '\r\n' +
            'MAN: "ssdp:discover"\r\n' +
            'MX: 1\r\n' +
            'ST: ssdp:all\r\n\r\n',
        );
        sock.send(msg, SSDP_PORT, SSDP_ADDR);
      });
    } catch {
      done();
    }
  });
}

export async function probeRouter({
  gateway,
  ports = [80, 443, 8080, 8443],
  timeoutMs = 2500,
  ssdpMs = 2000,
  skipSsdp = false,
  allowLoopback = false,
} = {}) {
  const notes = [READ_ONLY_NOTE];
  const gw = gateway === undefined ? await defaultGateway() : validateGateway(gateway, { allowLoopback });
  if (!gw) throw Error('No private default gateway found');

  const collector = { ip: collectorAddress(gw), port: 2055 };
  if (!collector.ip && gw.startsWith('127.')) collector.ip = '127.0.0.1';
  if (!collector.ip) notes.push('Could not determine this computer’s LAN address on the gateway subnet.');

  const httpPromise = Promise.all(
    ports.map(async (spec) => {
      const port = typeof spec === 'number' ? spec : spec.port;
      const scheme =
        typeof spec === 'number'
          ? port === 443 || port === 8443
            ? 'https'
            : 'http'
          : spec.scheme ?? (port === 443 || port === 8443 ? 'https' : 'http');
      const headers = { 'User-Agent': 'EgressLens-router-probe', Accept: 'text/html' };
      const first = await fetchBounded({ host: gw, port, secure: scheme === 'https', timeoutMs, headers });
      if (!first)
        return { report: { scheme, port, reachable: false }, detail: { scheme, port, reachable: false } };
      // Follow at most two same-host hops (3xx Location or meta refresh) so
      // the real admin page is fingerprinted; off-host targets are never fetched.
      let page = first;
      let path = '/';
      let cert = first.cert;
      for (let hops = 0; hops < 2; hops++) {
        let target;
        if (page.status >= 300 && page.status < 400 && page.headers.location)
          target = page.headers.location;
        else target = extractRefreshTarget(page.body);
        if (!target) break;
        const next = sameHostPath(target, { host: gw, port, scheme });
        if (!next || next === path) break;
        const res = await fetchBounded({ host: gw, port, secure: scheme === 'https', path: next, timeoutMs, headers });
        if (!res) break;
        path = next;
        page = res;
        if (res.cert) cert = res.cert;
      }
      const entry = {
        scheme,
        port,
        reachable: true,
        status: first.status,
        server: first.headers.server ? String(first.headers.server).slice(0, 120) : undefined,
        poweredBy: first.headers['x-powered-by'] ? String(first.headers['x-powered-by']).slice(0, 120) : undefined,
        ...certCommonNames(cert),
        title: extractTitle(page.body),
        location: first.headers.location ? String(first.headers.location).slice(0, 300) : undefined,
      };
      for (const k of Object.keys(entry)) if (entry[k] === undefined) delete entry[k];
      return { report: entry, detail: { ...entry, body: page.body.slice(0, 64 * 1024) } };
    }),
  );

  const ssdpPromise = (async () => {
    if (skipSsdp) return { upnp: { found: false, devices: [] }, details: [] };
    const locations = await ssdpSearch({ timeoutMs: ssdpMs });
    const devices = [];
    const details = [];
    for (const loc of locations.slice(0, 16)) {
      let url;
      try {
        url = new URL(loc);
      } catch {
        continue;
      }
      if (!['http:', 'https:'].includes(url.protocol)) continue;
      const allowed = url.hostname === gw || internal(hostName(url.hostname));
      if (!allowed) continue;
      const res = await fetchBounded({
        host: url.hostname,
        port: Number(url.port) || (url.protocol === 'https:' ? 443 : 80),
        secure: url.protocol === 'https:',
        path: url.pathname + url.search,
        timeoutMs: 2000,
        headers: { 'User-Agent': 'EgressLens-router-probe', Accept: 'text/xml, application/xml' },
      });
      if (!res || res.status >= 400) continue;
      const device = parseDescriptionXml(res.body);
      devices.push({ ...device, location: loc.slice(0, 300) });
      details.push(device);
    }
    return { upnp: { found: devices.length > 0, devices }, details };
  })();

  const [httpResults, ssdp] = await Promise.all([httpPromise, ssdpPromise]);
  const http = httpResults.map((r) => r.report);
  const details = httpResults.map((r) => r.detail);
  const fingerprint = classifyRouter({ http: details, upnp: { devices: ssdp.details } });
  const feed = feedFor(fingerprint.platform, collector, gw);

  return {
    gateway: gw,
    at: new Date().toISOString(),
    readOnly: true,
    collector,
    http,
    upnp: ssdp.upnp,
    fingerprint,
    feed,
    notes,
  };
}
