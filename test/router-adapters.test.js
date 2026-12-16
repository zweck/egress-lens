import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createSocket } from 'node:dgram';
import { spawnSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { mkdtempSync, statSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  buildOpenWrtScript,
  planOpenWrt,
  applyOpenWrt,
  verifyNetflowArrival,
  opnsenseAuth,
  parseOpnsenseConfig,
  encodeNetflowForm,
  planOpnsense,
} from '../live/router-adapters.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const ENV_KEY = 'OPNSENSE_API_KEY';
const ENV_SECRET = 'OPNSENSE_API_SECRET';
const savedEnv = { key: process.env[ENV_KEY], secret: process.env[ENV_SECRET] };
process.env[ENV_KEY] = 'testkey';
process.env[ENV_SECRET] = 'testsecret';

test.after(() => {
  if (savedEnv.key === undefined) delete process.env[ENV_KEY];
  else process.env[ENV_KEY] = savedEnv.key;
  if (savedEnv.secret === undefined) delete process.env[ENV_SECRET];
  else process.env[ENV_SECRET] = savedEnv.secret;
});

function netflow5Packet(device = '192.168.1.5', host = '8.8.8.8', bytes = 100) {
  const buf = Buffer.alloc(24 + 48);
  buf.writeUInt16BE(5, 0);
  buf.writeUInt16BE(1, 2);
  buf.writeUInt32BE(1000, 4);
  buf.writeUInt32BE(1700000000, 8);
  device.split('.').forEach((b, i) => buf.writeUInt8(Number(b), 24 + i));
  host.split('.').forEach((b, i) => buf.writeUInt8(Number(b), 24 + 4 + i));
  buf.writeUInt32BE(bytes, 24 + 20);
  buf.writeUInt32BE(0, 24 + 28);
  return buf;
}

async function freeUdpPort() {
  const sock = createSocket('udp4');
  await new Promise((resolve) => sock.bind(0, '127.0.0.1', resolve));
  const port = sock.address().port;
  await new Promise((resolve) => sock.close(resolve));
  return port;
}

// ---------------------------------------------------------------------------
// OpenWrt
// ---------------------------------------------------------------------------

test('buildOpenWrtScript contains the required UCI fields, backup and rollback', () => {
  const script = buildOpenWrtScript({ collector: '192.168.0.50', interface: 'br-lan', port: 2055 });
  assert.match(script, /^#!\/bin\/sh\nset -e\n/);
  assert.match(script, /cp -a \/etc\/config\/softflowd "\$BAK"/);
  assert.match(script, /softflowd\.egress-bak/);
  assert.match(script, /opkg update/);
  assert.match(script, /opkg install softflowd/);
  assert.match(script, /cat > \/etc\/config\/softflowd/);
  assert.match(script, /config softflowd/);
  assert.match(script, /option enabled '1'/);
  assert.match(script, /option interface 'br-lan'/);
  assert.match(script, /option host_port '192\.168\.0\.50:2055'/);
  assert.match(script, /option export_version '5'/);
  assert.match(script, /option max_flows '8192'/);
  assert.match(script, /option tracking_level 'full'/);
  assert.match(script, /\/etc\/init\.d\/softflowd enable/);
  assert.match(script, /\/etc\/init\.d\/softflowd restart/);
  assert.match(script, /rollback: if \[ -f \$BAK \]; then cp -a \$BAK \/etc\/config\/softflowd; else rm -f \/etc\/config\/softflowd; fi/);
  assert.throws(() => buildOpenWrtScript({ collector: '8.8.8.8' }), /Collector/);
  assert.throws(() => buildOpenWrtScript({ collector: '127.0.0.1' }), /Collector/);
  assert.throws(() => buildOpenWrtScript({ collector: '192.168.0.50', interface: 'br-lan; rm -rf /' }), /interface/);
  assert.throws(() => buildOpenWrtScript({ collector: '192.168.0.50', port: 0 }), /port/);
});

test('planOpenWrt validates inputs and returns the full plan', () => {
  const plan = planOpenWrt({
    host: '192.168.0.1',
    user: 'root',
    collector: '192.168.0.50',
    interface: 'br-lan',
    sshPort: 2222,
    port: 2056,
  });
  assert.equal(plan.adapter, 'openwrt');
  assert.equal(plan.host, '192.168.0.1');
  assert.equal(plan.user, 'root');
  assert.equal(plan.sshPort, 2222);
  assert.equal(plan.collector, '192.168.0.50');
  assert.equal(plan.port, 2056);
  assert.equal(plan.interface, 'br-lan');
  assert.match(plan.script, /option host_port '192\.168\.0\.50:2056'/);
  assert.match(plan.commandSummary, /ssh .*-p 2222 root@192\.168\.0\.1 'sh -s'/);
  assert.match(plan.rollback, /softflowd\.egress-bak/);

  const bad = (opts, re) => assert.throws(() => planOpenWrt(opts), re);
  const base = { host: '192.168.0.1', user: 'root', collector: '192.168.0.50' };
  bad({ ...base, host: '8.8.8.8' }, /Host/);
  bad({ ...base, host: '127.0.0.1' }, /Host/);
  bad({ ...base, host: '192.168.0.1; rm' }, /Host/);
  bad({ ...base, user: 'root;id' }, /user/);
  bad({ ...base, user: '-root' }, /user/);
  bad({ ...base, user: 'a'.repeat(33) }, /user/);
  bad({ ...base, interface: 'br-lan;rm' }, /interface/);
  bad({ ...base, interface: 'br lan' }, /interface/);
  bad({ ...base, collector: '8.8.8.8' }, /Collector/);
  bad({ ...base, collector: '127.0.0.1' }, /Collector/);
  bad({ ...base, sshPort: 0 }, /SSH port/);
  bad({ ...base, sshPort: 70000 }, /SSH port/);
  bad({ ...base, sshPort: '22;id' }, /SSH port/);
  bad({ ...base, port: 0 }, /NetFlow port/);
  bad({ ...base, port: 99999 }, /NetFlow port/);
});

function fakeSpawn({ code = 0, stdout = '', stderr = '', error = null } = {}) {
  const calls = [];
  const spawn = (cmd, args, opts) => {
    const child = new EventEmitter();
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    child.kill = () => {};
    child.stdin = {
      on() {},
      end(text) {
        const call = { cmd, args, opts, stdin: text };
        calls.push(call);
        setImmediate(() => {
          if (error) {
            child.emit('error', error);
            return;
          }
          if (stdout) child.stdout.emit('data', Buffer.from(stdout));
          if (stderr) child.stderr.emit('data', Buffer.from(stderr));
          child.emit('close', code);
        });
      },
    };
    return child;
  };
  return { spawn, calls };
}

test('applyOpenWrt runs ssh with exact argv and the script on stdin (no shell)', async () => {
  const plan = planOpenWrt({ host: '192.168.0.1', user: 'root', collector: '192.168.0.50', sshPort: 22 });
  const { spawn, calls } = fakeSpawn({ code: 0, stdout: 'Egress Lens: softflowd enabled\n' });
  const res = await applyOpenWrt(plan, { sshBin: 'ssh-custom', spawn, verifyMs: 0 });
  assert.equal(res.ok, true);
  assert.equal(res.verified, null);
  assert.match(res.note, /skipped/);
  assert.match(res.stdoutTail, /softflowd enabled/);
  assert.match(res.rollback, /softflowd\.egress-bak/);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].cmd, 'ssh-custom');
  assert.deepEqual(calls[0].args, [
    '-o',
    'BatchMode=yes',
    '-o',
    'ConnectTimeout=8',
    '-o',
    'StrictHostKeyChecking=accept-new',
    '-p',
    '22',
    'root@192.168.0.1',
    'sh -s',
  ]);
  assert.equal(calls[0].opts.shell, false);
  assert.equal(calls[0].stdin, plan.script);
  // The script never travels in argv (no shell interpolation of its body).
  assert.ok(!calls[0].args.some((a) => a.includes('softflowd') || a.includes('cat >')));
});

test('applyOpenWrt reports non-zero exit with stderr tail and rollback', async () => {
  const plan = planOpenWrt({ host: '192.168.0.1', user: 'root', collector: '192.168.0.50' });
  const { spawn } = fakeSpawn({ code: 3, stderr: 'sh: opkg: not found\n' });
  const res = await applyOpenWrt(plan, { spawn, verifyMs: 0 });
  assert.equal(res.ok, false);
  assert.match(res.error, /exited with code 3/);
  assert.match(res.stderrTail, /opkg: not found/);
  assert.match(res.rollback, /softflowd\.egress-bak/);
});

test('applyOpenWrt reports spawn errors (missing ssh) with rollback', async () => {
  const plan = planOpenWrt({ host: '192.168.0.1', user: 'root', collector: '192.168.0.50' });
  const { spawn } = fakeSpawn({ error: Error('spawn ssh ENOENT') });
  const res = await applyOpenWrt(plan, { spawn, verifyMs: 0 });
  assert.equal(res.ok, false);
  assert.match(res.error, /spawn ssh ENOENT/);
  assert.match(res.rollback, /softflowd\.egress-bak/);
});

test('applyOpenWrt verification succeeds when a NetFlow v5 packet arrives from the host', async () => {
  const port = await freeUdpPort();
  const plan = planOpenWrt({ host: '192.168.0.1', user: 'root', collector: '192.168.0.50', port });
  // planOpenWrt rejects loopback hosts; point the verification sender at
  // loopback so the test stays local.
  const localPlan = { ...plan, host: '127.0.0.1', port };
  const { spawn } = fakeSpawn({ code: 0 });
  const sender = createSocket('udp4');
  await new Promise((resolve) => sender.bind(0, '127.0.0.1', resolve));
  const timer = setInterval(() => sender.send(netflow5Packet(), port, '127.0.0.1'), 50);
  try {
    const res = await applyOpenWrt(localPlan, { spawn, verifyMs: 1500 });
    assert.equal(res.ok, true);
    assert.equal(res.verified, true);
  } finally {
    clearInterval(timer);
    sender.close();
  }
});

test('planOpenWrt rejects a loopback host (verification test uses a hand-built plan)', () => {
  assert.throws(
    () => planOpenWrt({ host: '127.0.0.1', user: 'root', collector: '192.168.0.50' }),
    /Host must be a private LAN IPv4/,
  );
});

test('verifyNetflowArrival accepts valid NetFlow v5 and rejects non-NetFlow traffic', async () => {
  const port = await freeUdpPort();
  const sender = createSocket('udp4');
  await new Promise((resolve) => sender.bind(0, '127.0.0.1', resolve));
  const timer = setInterval(() => sender.send(netflow5Packet(), port, '127.0.0.1'), 40);
  try {
    const res = await verifyNetflowArrival({ port, from: '127.0.0.1', timeoutMs: 1500 });
    assert.equal(res.verified, true);
  } finally {
    clearInterval(timer);
  }
  const port2 = await freeUdpPort();
  const timer2 = setInterval(() => sender.send(Buffer.from('not netflow'), port2, '127.0.0.1'), 40);
  try {
    const res = await verifyNetflowArrival({ port: port2, from: '127.0.0.1', timeoutMs: 250 });
    assert.equal(res.verified, false);
  } finally {
    clearInterval(timer2);
    sender.close();
  }
});

test('verifyNetflowArrival ignores packets from another host', async () => {
  const port = await freeUdpPort();
  const sender = createSocket('udp4');
  await new Promise((resolve) => sender.bind(0, '127.0.0.1', resolve));
  const timer = setInterval(() => sender.send(netflow5Packet(), port, '127.0.0.1'), 40);
  try {
    const res = await verifyNetflowArrival({ port, from: '192.168.0.1', timeoutMs: 250 });
    assert.equal(res.verified, false);
  } finally {
    clearInterval(timer);
    sender.close();
  }
});

// ---------------------------------------------------------------------------
// OPNsense
// ---------------------------------------------------------------------------

const sampleConfig = () => ({
  capture: {
    interfaces: ['lan'],
    egress_only: [],
    version: 'v9',
    targets: '10.0.0.1:2055',
  },
  collect: { enable: '0' },
  activeTimeout: '1800',
  inactiveTimeout: '15',
});

async function fakeOpnsense({ netflow = sampleConfig(), saved = { result: 'saved' }, reconf = { status: 'ok' }, exportRows, onReconfigure } = {}) {
  const requests = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      const entry = { method: req.method, url: req.url, headers: req.headers, body };
      requests.push(entry);
      const send = (code, obj) => {
        res.writeHead(code, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(obj));
      };
      const auth = 'Basic ' + Buffer.from('testkey:testsecret').toString('base64');
      if (req.headers.authorization !== auth) return send(401, { error: 'unauthorized' });
      if (req.method === 'GET' && req.url === '/api/diagnostics/netflow/getconfig')
        return send(200, { netflow });
      if (req.method === 'GET' && req.url === '/api/interfaces/overview/export')
        return send(200, exportRows ?? { rows: [{ identifier: 'lan' }, { identifier: 'wan' }, { identifier: 'lo' }] });
      if (req.method === 'POST' && req.url === '/api/diagnostics/netflow/setconfig')
        return send(200, typeof saved === 'function' ? saved(entry) : saved);
      if (req.method === 'POST' && req.url === '/api/diagnostics/netflow/reconfigure') {
        onReconfigure?.();
        return send(200, reconf);
      }
      send(404, { error: 'not found' });
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { server, port: server.address().port, requests };
}

function backupDir() {
  return mkdtempSync(join(tmpdir(), 'egress-opn-backup-'));
}

test('OPNsense config response is normalised defensively (string and array targets)', () => {
  const fromString = parseOpnsenseConfig({ netflow: sampleConfig() });
  assert.deepEqual(fromString.capture.targets, ['10.0.0.1:2055']);
  assert.deepEqual(fromString.capture.interfaces, ['lan']);
  assert.equal(fromString.activeTimeout, 1800);
  const fromArray = parseOpnsenseConfig({
    netflow: {
      capture: { interfaces: 'lan,wan', egress_only: ['wan'], version: 'v5', targets: ['a:1', 'b:2'] },
      collect: { enable: 1 },
      activeTimeout: 60,
      inactiveTimeout: '5',
    },
  });
  assert.deepEqual(fromArray.capture.interfaces, ['lan', 'wan']);
  assert.deepEqual(fromArray.capture.egress_only, ['wan']);
  assert.deepEqual(fromArray.capture.targets, ['a:1', 'b:2']);
  assert.equal(fromArray.collect.enable, '1');
  assert.equal(fromArray.activeTimeout, 60);
  assert.equal(fromArray.inactiveTimeout, 5);
  assert.throws(() => parseOpnsenseConfig({}), /missing netflow model/);
});

test('encodeNetflowForm emits PHP-style nested fields', () => {
  const form = encodeNetflowForm({
    capture: { interfaces: ['lan', 'wan'], egress_only: [], version: 'v5', targets: ['10.0.0.1:2055'] },
    collect: { enable: '0' },
    activeTimeout: 1800,
    inactiveTimeout: 15,
  });
  const params = new URLSearchParams(form);
  assert.equal(params.get('netflow[capture][version]'), 'v5');
  assert.deepEqual(params.getAll('netflow[capture][interfaces][]'), ['lan', 'wan']);
  assert.equal(params.get('netflow[capture][egress_only]'), '');
  assert.deepEqual(params.getAll('netflow[capture][targets][]'), ['10.0.0.1:2055']);
  assert.equal(params.get('netflow[collect][enable]'), '0');
  assert.equal(params.get('netflow[activeTimeout]'), '1800');
  assert.equal(params.get('netflow[inactiveTimeout]'), '15');
});

test('opnsenseAuth requires both env vars and never echoes values', () => {
  assert.throws(() => opnsenseAuth({}), /OPNSENSE_API_KEY/);
  assert.throws(() => opnsenseAuth({ OPNSENSE_API_KEY: 'k' }), /OPNSENSE_API_SECRET/);
  assert.deepEqual(opnsenseAuth({ OPNSENSE_API_KEY: 'k', OPNSENSE_API_SECRET: 's' }), { key: 'k', secret: 's' });
});

test('planOpnsense dry-run reads config only (GET only, no POST) and plans v5 + target', async () => {
  const { server, port, requests } = await fakeOpnsense();
  try {
    const plan = await planOpnsense(
      { host: '192.168.0.1', baseUrl: `http://127.0.0.1:${port}`, collector: '192.168.0.50', verify: false },
      fetch,
    );
    assert.equal(plan.adapter, 'opnsense');
    assert.equal(plan.apply, false);
    assert.equal(plan.changes.version, 'v5');
    assert.deepEqual(plan.changes.targetsBefore, ['10.0.0.1:2055']);
    assert.deepEqual(plan.changes.targetsAfter, ['10.0.0.1:2055', '192.168.0.50:2055']);
    assert.deepEqual(plan.changes.interfaces, ['lan']);
    assert.equal(plan.current.capture.version, 'v9');
    assert.equal(plan.current.collect.enable, '0');
    assert.deepEqual(
      requests.map((r) => `${r.method} ${r.url}`),
      ['GET /api/diagnostics/netflow/getconfig'],
    );
    assert.ok(!JSON.stringify(plan).includes('testkey'));
    assert.ok(!JSON.stringify(plan).includes('testsecret'));
  } finally {
    server.close();
  }
});

test('planOpnsense dedupes an already-present target and accepts array targets', async () => {
  const netflow = sampleConfig();
  netflow.capture.targets = ['10.0.0.1:2055', '192.168.0.50:2055'];
  const { server, port } = await fakeOpnsense({ netflow });
  try {
    const plan = await planOpnsense(
      { host: '192.168.0.1', baseUrl: `http://127.0.0.1:${port}`, collector: '192.168.0.50', verify: false },
      fetch,
    );
    assert.deepEqual(plan.changes.targetsBefore, ['10.0.0.1:2055', '192.168.0.50:2055']);
    assert.deepEqual(plan.changes.targetsAfter, ['10.0.0.1:2055', '192.168.0.50:2055']);
  } finally {
    server.close();
  }
});

test('planOpnsense discovers interfaces from overview export when capture interfaces are empty', async () => {
  const netflow = sampleConfig();
  netflow.capture.interfaces = [];
  const { server, port, requests } = await fakeOpnsense({ netflow });
  try {
    const plan = await planOpnsense(
      { host: '192.168.0.1', baseUrl: `http://127.0.0.1:${port}`, collector: '192.168.0.50', verify: false },
      fetch,
    );
    assert.deepEqual(plan.changes.interfaces, ['lan', 'wan']);
    assert.deepEqual(
      requests.map((r) => `${r.method} ${r.url}`),
      ['GET /api/diagnostics/netflow/getconfig', 'GET /api/interfaces/overview/export'],
    );
  } finally {
    server.close();
  }
});

test('planOpnsense fails clearly when no interfaces exist and --interfaces is absent', async () => {
  const netflow = sampleConfig();
  netflow.capture.interfaces = [];
  const { server, port, requests } = await fakeOpnsense({ netflow, exportRows: { rows: [] } });
  try {
    await assert.rejects(
      () =>
        planOpnsense(
          { host: '192.168.0.1', baseUrl: `http://127.0.0.1:${port}`, collector: '192.168.0.50', verify: false },
          fetch,
        ),
      /pass --interfaces=lan,wan/,
    );
    assert.ok(requests.every((r) => r.method === 'GET'));
  } finally {
    server.close();
  }
});

test('planOpnsense uses supplied interfaces and validates them', async () => {
  const { server, port } = await fakeOpnsense();
  try {
    const plan = await planOpnsense(
      {
        host: '192.168.0.1',
        baseUrl: `http://127.0.0.1:${port}`,
        collector: '192.168.0.50',
        interfaces: 'wan,opt1',
        verify: false,
      },
      fetch,
    );
    assert.deepEqual(plan.changes.interfaces, ['wan', 'opt1']);
    await assert.rejects(
      () =>
        planOpnsense(
          {
            host: '192.168.0.1',
            baseUrl: `http://127.0.0.1:${port}`,
            collector: '192.168.0.50',
            interfaces: 'lan;rm',
          },
          fetch,
        ),
      /Invalid interface/,
    );
  } finally {
    server.close();
  }
});

test('planOpnsense apply refuses without confirm and saves no backup', async () => {
  const { server, port, requests } = await fakeOpnsense();
  const dir = backupDir();
  try {
    await assert.rejects(
      () =>
        planOpnsense(
          {
            host: '192.168.0.1',
            baseUrl: `http://127.0.0.1:${port}`,
            collector: '192.168.0.50',
            backupDir: dir,
            apply: true,
            confirm: false,
            verify: false,
          },
          fetch,
        ),
      /confirm/,
    );
    assert.ok(requests.every((r) => r.method === 'GET'));
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('planOpnsense apply writes a 0600 backup, POSTs form setconfig + reconfigure', async () => {
  const { server, port, requests } = await fakeOpnsense();
  const dir = backupDir();
  try {
    const res = await planOpnsense(
      {
        host: '127.0.0.1',
        baseUrl: `http://127.0.0.1:${port}`,
        collector: '192.168.0.50',
        backupDir: dir,
        apply: true,
        confirm: true,
        verify: false,
      },
      fetch,
    );
    assert.equal(res.ok, true);
    assert.equal(res.adapter, 'opnsense');
    assert.equal(res.verified, null);
    assert.match(res.note, /skipped/);
    assert.equal(res.backupPath, join(dir, 'router-backup-opnsense-127.0.0.1.json'));
    // Node exposes only the read-only bit of Windows file permissions.
    if (process.platform !== 'win32') {
      assert.equal(statSync(dir).mode & 0o777, 0o700);
      assert.equal(statSync(res.backupPath).mode & 0o777, 0o600);
    }
    const backup = JSON.parse(readFileSync(res.backupPath, 'utf8'));
    assert.equal(backup.capture.version, 'v9');
    assert.deepEqual(backup.capture.targets, ['10.0.0.1:2055']);
    assert.equal(backup.collect.enable, '0');
    assert.ok(!readFileSync(res.backupPath, 'utf8').includes('testsecret'));

    const posts = requests.filter((r) => r.method === 'POST');
    assert.deepEqual(
      posts.map((r) => r.url),
      ['/api/diagnostics/netflow/setconfig', '/api/diagnostics/netflow/reconfigure'],
    );
    assert.match(posts[0].headers['content-type'], /application\/x-www-form-urlencoded/);
    const auth = 'Basic ' + Buffer.from('testkey:testsecret').toString('base64');
    assert.equal(posts[0].headers.authorization, auth);
    const params = new URLSearchParams(posts[0].body);
    assert.equal(params.get('netflow[capture][version]'), 'v5');
    assert.deepEqual(params.getAll('netflow[capture][targets][]'), ['10.0.0.1:2055', '192.168.0.50:2055']);
    assert.deepEqual(params.getAll('netflow[capture][interfaces][]'), ['lan']);
    assert.equal(params.get('netflow[capture][egress_only]'), '');
    assert.equal(params.get('netflow[collect][enable]'), '0');
    assert.equal(params.get('netflow[activeTimeout]'), '1800');
    assert.equal(params.get('netflow[inactiveTimeout]'), '15');
    assert.equal(posts[1].body, '');

    const blob = JSON.stringify(res);
    assert.ok(!blob.includes('testkey'));
    assert.ok(!blob.includes('testsecret'));
    assert.match(res.rollbackHint, /router-backup-opnsense-127\.0\.0\.1\.json/);
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('planOpnsense apply verifies NetFlow arrival when a packet arrives from the host', async () => {
  const netflowPort = await freeUdpPort();
  const sender = createSocket('udp4');
  await new Promise((resolve) => sender.bind(0, '127.0.0.1', resolve));
  let timer;
  const { server, port } = await fakeOpnsense({
    onReconfigure: () => {
      timer = setInterval(() => sender.send(netflow5Packet(), netflowPort, '127.0.0.1'), 40);
    },
  });
  const dir = backupDir();
  try {
    const res = await planOpnsense(
      {
        host: '127.0.0.1',
        baseUrl: `http://127.0.0.1:${port}`,
        collector: '192.168.0.50',
        netflowPort,
        backupDir: dir,
        apply: true,
        confirm: true,
        verify: { timeoutMs: 1500 },
      },
      fetch,
    );
    assert.equal(res.ok, true);
    assert.equal(res.verified, true);
    assert.deepEqual(res.changes.targetsAfter, ['10.0.0.1:2055', `192.168.0.50:${netflowPort}`]);
  } finally {
    clearInterval(timer);
    sender.close();
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('planOpnsense surfaces setconfig validation failures without reconfigure', async () => {
  const { server, port, requests } = await fakeOpnsense({
    saved: { result: 'failed', validations: { 'netflow.capture.targets': 'invalid target' } },
  });
  const dir = backupDir();
  try {
    await assert.rejects(
      () =>
        planOpnsense(
          {
            host: '127.0.0.1',
            baseUrl: `http://127.0.0.1:${port}`,
            collector: '192.168.0.50',
            backupDir: dir,
            apply: true,
            confirm: true,
            verify: false,
          },
          fetch,
        ),
      /validation failed.*netflow\.capture\.targets/,
    );
    assert.ok(!requests.some((r) => r.url.endsWith('/reconfigure')));
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('planOpnsense surfaces reconfigure failures', async () => {
  const { server, port } = await fakeOpnsense({ reconf: { status: 'error' } });
  const dir = backupDir();
  try {
    await assert.rejects(
      () =>
        planOpnsense(
          {
            host: '127.0.0.1',
            baseUrl: `http://127.0.0.1:${port}`,
            collector: '192.168.0.50',
            backupDir: dir,
            apply: true,
            confirm: true,
            verify: false,
          },
          fetch,
        ),
      /reconfigure failed/,
    );
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('planOpnsense reports HTTP 401 cleanly without leaking credentials', async () => {
  const requests = [];
  const server = createServer((req, res) => {
    requests.push(req.url);
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'unauthorized' }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    await assert.rejects(
      () =>
        planOpnsense(
          { host: '192.168.0.1', baseUrl: `http://127.0.0.1:${port}`, collector: '192.168.0.50', verify: false },
          fetch,
        ),
      (err) => {
        assert.match(err.message, /HTTP 401/);
        assert.ok(!String(err.message).includes('testkey'));
        assert.ok(!String(err.message).includes('testsecret'));
        return true;
      },
    );
  } finally {
    server.close();
  }
});

test('planOpnsense fails clearly without env credentials (dry-run and apply)', async () => {
  const saved = { key: process.env[ENV_KEY], secret: process.env[ENV_SECRET] };
  delete process.env[ENV_KEY];
  delete process.env[ENV_SECRET];
  const { server, port, requests } = await fakeOpnsense();
  try {
    const opts = {
      host: '192.168.0.1',
      baseUrl: `http://127.0.0.1:${port}`,
      collector: '192.168.0.50',
      verify: false,
    };
    await assert.rejects(() => planOpnsense(opts, fetch), /OPNSENSE_API_KEY/);
    await assert.rejects(() => planOpnsense({ ...opts, apply: true, confirm: true }, fetch), /OPNSENSE_API_KEY/);
    assert.equal(requests.length, 0);
  } finally {
    process.env[ENV_KEY] = saved.key;
    process.env[ENV_SECRET] = saved.secret;
    server.close();
  }
});

test('planOpnsense rejects public hosts and public collectors before any request', async () => {
  let called = 0;
  const fetchImpl = async () => {
    called++;
    throw Error('should not be called');
  };
  await assert.rejects(
    () => planOpnsense({ host: '8.8.8.8', collector: '192.168.0.50' }, fetchImpl),
    /Host must be a private LAN IPv4/,
  );
  await assert.rejects(
    () => planOpnsense({ host: '192.168.0.1', collector: '8.8.8.8' }, fetchImpl),
    /Collector must be a private LAN IPv4/,
  );
  await assert.rejects(
    () => planOpnsense({ host: '192.168.0.1', port: 0, collector: '192.168.0.50' }, fetchImpl),
    /Invalid API port/,
  );
  await assert.rejects(
    () => planOpnsense({ host: '192.168.0.1', scheme: 'gopher', collector: '192.168.0.50' }, fetchImpl),
    /Scheme/,
  );
  assert.equal(called, 0);
});

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

test('router.js configure openwrt dry-run --json prints the plan and exits 0', () => {
  const r = spawnSync(
    process.execPath,
    ['router.js', 'configure', 'openwrt', '--host=192.168.0.1', '--user=root', '--collector=192.168.0.50', '--json'],
    { cwd: root, encoding: 'utf8' },
  );
  assert.equal(r.status, 0, r.stderr);
  const plan = JSON.parse(r.stdout);
  assert.equal(plan.adapter, 'openwrt');
  assert.equal(plan.host, '192.168.0.1');
  assert.match(plan.script, /option host_port '192\.168\.0\.50:2055'/);
  assert.match(plan.commandSummary, /ssh /);
  // Dry-run is human-readable too
  const human = spawnSync(
    process.execPath,
    ['router.js', 'configure', 'openwrt', '--host=192.168.0.1', '--user=root', '--collector=192.168.0.50'],
    { cwd: root, encoding: 'utf8' },
  );
  assert.equal(human.status, 0);
  assert.match(human.stdout, /dry run/i);
  assert.match(human.stdout, /option host_port/);
});

test('router.js configure apply without --confirm is refused before any spawn or network', () => {
  const ow = spawnSync(
    process.execPath,
    ['router.js', 'configure', 'openwrt', '--host=192.168.0.1', '--user=root', '--collector=192.168.0.50', '--apply', '--json'],
    { cwd: root, encoding: 'utf8' },
  );
  assert.equal(ow.status, 1);
  assert.match(ow.stderr, /--confirm/);
  assert.equal(ow.stdout.trim(), '');
  const opn = spawnSync(
    process.execPath,
    ['router.js', 'configure', 'opnsense', '--host=192.168.0.1', '--collector=192.168.0.50', '--apply'],
    {
      cwd: root,
      encoding: 'utf8',
      env: { ...process.env, OPNSENSE_API_KEY: '', OPNSENSE_API_SECRET: '' },
    },
  );
  assert.equal(opn.status, 1);
  assert.match(opn.stderr, /--confirm/);
});

test('router.js configure rejects unknown adapters/options and handles manual platforms', () => {
  const unknownAdapter = spawnSync(process.execPath, ['router.js', 'configure', 'wat'], { cwd: root, encoding: 'utf8' });
  assert.equal(unknownAdapter.status, 1);
  assert.match(unknownAdapter.stderr, /Unknown configure adapter/);

  const unknownOpt = spawnSync(
    process.execPath,
    ['router.js', 'configure', 'openwrt', '--host=192.168.0.1', '--user=root', '--bogus=1'],
    { cwd: root, encoding: 'utf8' },
  );
  assert.equal(unknownOpt.status, 1);
  assert.match(unknownOpt.stderr, /Unknown option: --bogus/);

  const tplink = spawnSync(process.execPath, ['router.js', 'configure', 'tplink'], { cwd: root, encoding: 'utf8' });
  assert.equal(tplink.status, 1);
  assert.match(tplink.stdout, /TP-Link consumer router/);
  assert.match(tplink.stderr, /No automatic adapter/);

  for (const adapter of ['pfsense', 'unifi', 'generic']) {
    const r = spawnSync(process.execPath, ['router.js', 'configure', adapter], { cwd: root, encoding: 'utf8' });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /No automatic adapter/);
  }

  const noHost = spawnSync(process.execPath, ['router.js', 'configure', 'openwrt', '--user=root'], {
    cwd: root,
    encoding: 'utf8',
  });
  assert.equal(noHost.status, 1);
  assert.match(noHost.stderr, /Missing required option: --host/);

  const help = spawnSync(process.execPath, ['router.js', '--help'], { cwd: root, encoding: 'utf8' });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /configure openwrt/);
  assert.match(help.stdout, /configure opnsense/);
});

test('router.js configure opnsense dry-run fails clearly when env credentials are missing', () => {
  const r = spawnSync(
    process.execPath,
    ['router.js', 'configure', 'opnsense', '--host=192.168.0.1', '--collector=192.168.0.50'],
    {
      cwd: root,
      encoding: 'utf8',
      env: { ...process.env, OPNSENSE_API_KEY: '', OPNSENSE_API_SECRET: '' },
    },
  );
  assert.equal(r.status, 1);
  assert.match(r.stderr, /OPNSENSE_API_KEY/);
  assert.doesNotMatch(r.stderr, /\n\s+at /);
});
