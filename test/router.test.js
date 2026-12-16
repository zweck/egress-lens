import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  parseLinuxRoute,
  parseMacRoute,
  parseWindowsRoute,
  validateGateway,
  classifyRouter,
  certCommonNames,
  extractRefreshTarget,
  feedFor,
  parseSsdpResponse,
  parseDescriptionXml,
  probeRouter,
} from '../live/router.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

const linuxRoute = [
  'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT',
  'wlp13s0\t00000000\t0100A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0',
  'wlp13s0\t0000A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0',
  'wlp13s0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0',
].join('\n');

test('parseLinuxRoute reads the default gateway little-endian', () => {
  assert.equal(parseLinuxRoute(linuxRoute), '192.168.0.1');
  // 10.x default, 0x0A0000A8 little-endian -> 168.0.0.10
  const text = 'eth0\t00000000\t0A0000A8\t0003\t0\t0\t100\t00000000\t0\t0\t0';
  assert.equal(parseLinuxRoute(text), '168.0.0.10');
  // Destination has no gateway flag
  const noGw = 'eth0\t00000000\t00000000\t0001\t0\t0\t100\t00000000\t0\t0\t0';
  assert.equal(parseLinuxRoute(noGw), null);
  assert.equal(parseLinuxRoute(''), null);
});

test('parseMacRoute reads the gateway line', () => {
  const text = `   route to: default
destination: default
       mask: default
    gateway: 192.168.1.254
        interface: en0
`;
  assert.equal(parseMacRoute(text), '192.168.1.254');
  assert.equal(parseMacRoute('no gateway here'), null);
});

test('parseWindowsRoute trims the PowerShell next hop', () => {
  assert.equal(parseWindowsRoute('192.168.1.1\r\n'), '192.168.1.1');
  assert.equal(parseWindowsRoute('  10.0.0.138  \n'), '10.0.0.138');
  assert.equal(parseWindowsRoute(''), null);
  assert.equal(parseWindowsRoute('not-an-ip'), null);
});

test('validateGateway accepts only private LAN addresses (loopback only when allowed)', () => {
  assert.equal(validateGateway('192.168.0.1'), '192.168.0.1');
  assert.equal(validateGateway('10.1.2.3'), '10.1.2.3');
  assert.equal(validateGateway('172.16.5.1'), '172.16.5.1');
  assert.equal(validateGateway('8.8.8.8'), null);
  assert.equal(validateGateway('1.1.1.1'), null);
  assert.equal(validateGateway('127.0.0.1'), null);
  assert.equal(validateGateway('127.0.0.1', { allowLoopback: true }), '127.0.0.1');
  assert.equal(validateGateway('0.0.0.0'), null);
  assert.equal(validateGateway('255.255.255.255'), null);
  assert.equal(validateGateway('192.168.0.1; rm -rf /'), null);
  assert.equal(validateGateway(undefined), null);
});

test('classifyRouter detects OpenWrt, OPNsense, pfSense, UniFi, generic and unknown', () => {
  const r = (o) => classifyRouter(o);
  assert.equal(
    r({ http: [{ reachable: true, title: 'OpenWrt - LuCI', server: 'uhttpd' }] }).platform,
    'openwrt',
  );
  assert.equal(r({ http: [{ reachable: true, body: '<link href="/luci-static/x.css">' }] }).platform, 'openwrt');
  assert.equal(
    r({ http: [{ reachable: true, server: 'uhttpd', title: 'Administration' }] }).platform,
    'openwrt',
  );
  assert.equal(r({ http: [{ reachable: true, title: 'OPNsense' }] }).platform, 'opnsense');
  assert.equal(r({ http: [{ reachable: true, title: 'pfSense' }] }).platform, 'pfsense');
  assert.equal(r({ http: [{ reachable: true, title: 'UniFi' }] }).platform, 'unifi');
  assert.equal(r({ http: [{ reachable: true, body: 'Ubiquiti Networks' }] }).platform, 'unifi');
  assert.equal(r({ http: [{ reachable: true, title: 'Router Login', status: 200 }] }).platform, 'generic');
  assert.equal(r({ http: [{ reachable: false }] }).platform, 'unknown');
  assert.equal(r({}).platform, 'unknown');
  assert.equal(r({ upnp: { devices: [{ manufacturer: 'Ubiquiti' }] } }).platform, 'unifi');
  const ow = r({ http: [{ reachable: true, title: 'OpenWrt - LuCI', server: 'uhttpd' }] });
  assert.equal(ow.confidence, 'high');
  assert.ok(ow.evidence.length >= 2);
  assert.ok(ow.evidence.some((e) => /LuCI|OpenWrt/.test(e)));
});

test('SSDP and UPnP XML parsers', () => {
  const headers = parseSsdpResponse(
    'HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLOCATION: http://192.168.0.1:1900/desc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n',
  );
  assert.equal(headers.LOCATION, 'http://192.168.0.1:1900/desc.xml');
  assert.equal(headers.ST, 'urn:schemas-upnp-org:device:InternetGatewayDevice:1');
  const device = parseDescriptionXml(`<?xml version="1.0"?><root><device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName><![CDATA[Router & Home]]></friendlyName>
    <manufacturer>OpenWrt</manufacturer>
    <modelName>  LuCI   Router </modelName>
    <modelNumber>V1</modelNumber>
  </device></root>`);
  assert.deepEqual(device, {
    friendlyName: 'Router & Home',
    manufacturer: 'OpenWrt',
    modelName: 'LuCI Router',
    modelNumber: 'V1',
    deviceType: 'urn:schemas-upnp-org:device:InternetGatewayDevice:1',
  });
  assert.deepEqual(parseDescriptionXml('<root></root>'), {});
});

async function fakeServer(handler) {
  const server = createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return { server, port };
}

test('probeRouter fingerprints a loopback fake OpenWrt admin UI', async () => {
  const hits = [];
  const { server, port } = await fakeServer((req, res) => {
    hits.push(req.url);
    res.writeHead(200, { 'Content-Type': 'text/html', Server: 'uhttpd', 'X-Powered-By': 'LuCI' });
    res.end('<html><head><title>  OpenWrt -  LuCI </title></head><body>luci-static</body></html>');
  });
  try {
    const report = await probeRouter({
      gateway: '127.0.0.1',
      ports: [port],
      skipSsdp: true,
      allowLoopback: true,
      timeoutMs: 1500,
    });
    assert.equal(report.readOnly, true);
    assert.equal(report.gateway, '127.0.0.1');
    assert.equal(report.http.length, 1);
    assert.equal(report.http[0].reachable, true);
    assert.equal(report.http[0].status, 200);
    assert.equal(report.http[0].title, 'OpenWrt - LuCI');
    assert.equal(report.http[0].server, 'uhttpd');
    assert.equal(report.fingerprint.platform, 'openwrt');
    assert.equal(report.feed.adapter, 'openwrt');
    assert.equal(report.feed.configurable, 'ssh');
    assert.ok(report.feed.steps.some((s) => s.includes(':2055')));
    assert.ok(report.notes.includes('Read-only probe. No router settings were changed, no credentials were used.'));
    assert.deepEqual(hits, ['/']);
    // Report entries do not carry the scraped body
    assert.equal(report.http[0].body, undefined);
  } finally {
    server.close();
  }
});

test('probeRouter reports unreachable ports and does not follow redirects', async () => {
  const paths = [];
  const { server, port } = await fakeServer((req, res) => {
    paths.push(req.url);
    res.writeHead(302, { Location: 'http://example.com/redirected' });
    res.end('moved');
  });
  // Pick a port that is closed: bind then close.
  const closed = await fakeServer((req, res) => res.end());
  const deadPort = closed.port;
  await new Promise((resolve) => closed.server.close(resolve));
  try {
    const report = await probeRouter({
      gateway: '127.0.0.1',
      ports: [port, deadPort],
      skipSsdp: true,
      allowLoopback: true,
      timeoutMs: 1500,
    });
    const live = report.http.find((h) => h.port === port);
    const dead = report.http.find((h) => h.port === deadPort);
    assert.equal(live.reachable, true);
    assert.equal(live.status, 302);
    assert.equal(live.location, 'http://example.com/redirected');
    assert.equal(dead.reachable, false);
    assert.deepEqual(paths, ['/']);
  } finally {
    server.close();
  }
});

test('probeRouter rejects public and loopback gateways unless allowed', async () => {
  await assert.rejects(() => probeRouter({ gateway: '8.8.8.8' }), /No private default gateway/);
  await assert.rejects(
    () => probeRouter({ gateway: '127.0.0.1', ports: [1], skipSsdp: true, timeoutMs: 100 }),
    /No private default gateway/,
  );
});

test('classifyRouter detects TP-Link from TLS cert CN and feedFor reports no export', () => {
  const byCert = classifyRouter({ http: [{ reachable: true, certCN: 'tplinkwifi.net', certIssuer: 'TP-Link' }] });
  assert.equal(byCert.platform, 'tplink');
  assert.ok(byCert.evidence.some((e) => e.startsWith('tls cert')));
  assert.equal(classifyRouter({ http: [{ reachable: true, title: 'Archer C7' }] }).platform, 'tplink');
  assert.equal(classifyRouter({ http: [{ reachable: true, server: 'TP-Link Web Server' }] }).platform, 'tplink');
  assert.equal(classifyRouter({ upnp: { devices: [{ modelName: 'Deco M5' }] } }).platform, 'tplink');
  assert.equal(classifyRouter({ http: [{ reachable: true, title: 'TL-WR841N' }] }).platform, 'tplink');
  const feed = feedFor('tplink', { ip: '192.168.0.10', port: 2055 }, '192.168.0.1');
  assert.equal(feed.kind, 'netflow-v5');
  assert.equal(feed.configurable, 'none');
  assert.equal(feed.adapter, null);
  assert.equal(feed.label, 'TP-Link consumer router');
  assert.ok(feed.steps.some((s) => /no NetFlow\/IPFIX export/i.test(s)));
  assert.match(feedFor('openwrt', { ip: '192.168.0.10' }, '192.168.0.1').command, /configure openwrt --host=192\.168\.0\.1/);
  assert.match(feedFor('opnsense', { ip: '192.168.0.10' }, '192.168.0.1').command, /configure opnsense/);
});

test('certCommonNames sanitises CN values and extracts meta-refresh targets', () => {
  assert.deepEqual(certCommonNames({ subject: { CN: ' tplinkwifi.net\n' }, issuer: { CN: 'TP-Link' } }), {
    certCN: 'tplinkwifi.net',
    certIssuer: 'TP-Link',
  });
  assert.deepEqual(certCommonNames(null), {});
  assert.equal(certCommonNames({ subject: { CN: 'x'.repeat(200) } }).certCN.length, 120);
  assert.equal(
    extractRefreshTarget('<html><head><META HTTP-EQUIV="refresh" CONTENT="0; URL=/webpages/index.html"></head></html>'),
    '/webpages/index.html',
  );
  assert.equal(extractRefreshTarget('<meta content="5; url=login.htm" http-equiv="Refresh">'), 'login.htm');
  assert.equal(extractRefreshTarget('<title>plain</title>'), undefined);
});

test('probeRouter follows a same-host meta refresh but never an off-host target', async () => {
  const paths = [];
  const { server, port } = await fakeServer((req, res) => {
    paths.push(req.url);
    if (req.url === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><head><meta http-equiv="refresh" content="0; URL=/webpages/index.html"></head></html>');
      return;
    }
    if (req.url === '/webpages/index.html') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><head><title>TP-Link Router</title></head><body>tp-link archer</body></html>');
      return;
    }
    res.writeHead(404).end('nope');
  });
  const offPaths = [];
  const { server: offServer, port: offPort } = await fakeServer((req, res) => {
    offPaths.push(req.url);
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<html><head><meta http-equiv="refresh" content="0; URL=http://example.com/x"></head><title>Stay</title></html>');
  });
  try {
    const report = await probeRouter({
      gateway: '127.0.0.1',
      ports: [port],
      skipSsdp: true,
      allowLoopback: true,
      timeoutMs: 1500,
    });
    assert.deepEqual(paths, ['/', '/webpages/index.html']);
    assert.equal(report.http[0].title, 'TP-Link Router');
    assert.equal(report.fingerprint.platform, 'tplink');

    const off = await probeRouter({
      gateway: '127.0.0.1',
      ports: [offPort],
      skipSsdp: true,
      allowLoopback: true,
      timeoutMs: 1500,
    });
    assert.deepEqual(offPaths, ['/']);
    assert.equal(off.http[0].title, 'Stay');
  } finally {
    server.close();
    offServer.close();
  }
});

test('probeRouter records the TLS peer certificate CN over HTTPS', async (t) => {
  const { mkdtempSync, writeFileSync, readFileSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { createServer: createHttpsServer } = await import('node:https');
  const dir = mkdtempSync(join(tmpdir(), 'egress-cert-'));
  const keyPath = join(dir, 'key.pem');
  const certPath = join(dir, 'cert.pem');
  const gen = spawnSync(
    'openssl',
    [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
      '-keyout', keyPath, '-out', certPath, '-subj', '/CN=tplinkwifi.net/O=TP-Link',
    ],
    { encoding: 'utf8' },
  );
  if (gen.status !== 0) {
    rmSync(dir, { recursive: true, force: true });
    t.skip('openssl unavailable');
    return;
  }
  const server = createHttpsServer(
    { key: readFileSync(keyPath), cert: readFileSync(certPath) },
    (req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><head><title>TP-Link Router</title></head><body>login</body></html>');
    },
  );
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    const report = await probeRouter({
      gateway: '127.0.0.1',
      ports: [{ port, scheme: 'https' }],
      skipSsdp: true,
      allowLoopback: true,
      timeoutMs: 2000,
    });
    assert.equal(report.http[0].certCN, 'tplinkwifi.net');
    assert.equal(report.http[0].certIssuer, 'tplinkwifi.net');
    assert.equal(report.fingerprint.platform, 'tplink');
    assert.ok(report.fingerprint.evidence.some((e) => e.startsWith('tls cert: tplinkwifi.net')));
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('router CLI: --help exits 0, invalid gateway exits 2 without stack', () => {
  const help = spawnSync(process.execPath, ['router.js', '--help'], { cwd: root, encoding: 'utf8' });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage: node router\.js probe/);
  const bad = spawnSync(process.execPath, ['router.js', 'probe', '--gateway=8.8.8.8', '--json'], {
    cwd: root,
    encoding: 'utf8',
  });
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /Router probe failed/);
  assert.doesNotMatch(bad.stderr, /at .*router\.js/);
  assert.equal(bad.stdout.trim(), '');
});

test('probeRouter decodes gzip admin pages and keeps the cert across a redirect hop', async (t) => {
  const { gzipSync } = await import('node:zlib');
  const { mkdtempSync, writeFileSync, readFileSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { createServer: createHttpsServer } = await import('node:https');
  const dir = mkdtempSync(join(tmpdir(), 'egress-gzip-'));
  const keyPath = join(dir, 'key.pem');
  const certPath = join(dir, 'cert.pem');
  const gen = spawnSync(
    'openssl',
    [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
      '-keyout', keyPath, '-out', certPath, '-subj', '/CN=tplinkwifi.net',
    ],
    { encoding: 'utf8' },
  );
  if (gen.status !== 0) {
    rmSync(dir, { recursive: true, force: true });
    t.skip('openssl unavailable');
    return;
  }
  const server = createHttpsServer(
    { key: readFileSync(keyPath), cert: readFileSync(certPath) },
    (req, res) => {
      if (req.url === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html', 'Content-Encoding': 'gzip' });
        res.end(
          gzipSync(
            '<html><head><meta http-equiv="refresh" content="0; URL=/webpages/index.html" /></head></html>',
          ),
        );
      } else {
        res.writeHead(200, { 'Content-Type': 'text/html', 'Content-Encoding': 'gzip' });
        res.end(gzipSync('<html><head><title>TP-Link Router</title></head><body>login</body></html>'));
      }
    },
  );
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    const report = await probeRouter({
      gateway: '127.0.0.1',
      ports: [{ port, scheme: 'https' }],
      skipSsdp: true,
      allowLoopback: true,
      timeoutMs: 2000,
    });
    assert.equal(report.http[0].certCN, 'tplinkwifi.net');
    assert.equal(report.http[0].title, 'TP-Link Router');
    assert.equal(report.fingerprint.platform, 'tplink');
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
