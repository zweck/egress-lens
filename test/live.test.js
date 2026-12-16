import test from 'node:test';
import assert from 'node:assert/strict';
import { LocalTraffic, neighbours, sockets } from '../live/platform.js';
import { Gateway, netflow5, LogFeed } from '../live/feed.js';
import { Alerts } from '../live/monitor.js';
import { classify } from '../web/model.js';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const local = [{ address: '192.168.1.8', netmask: '255.255.255.0' }];
test('all neighbour adapters ignore self, unresolved and broadcast entries', () => {
  const want = ['192.168.1.12'];
  assert.deepEqual(
    neighbours('win32', '192.168.1.8\r\n192.168.1.12\r\n192.168.1.255\r\n10.0.0.7', local),
    want,
  );
  assert.deepEqual(
    neighbours(
      'darwin',
      '? (192.168.1.12) at aa:bb:cc:dd:ee:ff on en0\n? (192.168.1.13) at (incomplete) on en0',
      local,
    ),
    want,
  );
  assert.deepEqual(
    neighbours(
      'linux',
      JSON.stringify([
        { dst: want[0], lladdr: 'aa', state: ['STALE'] },
        { dst: '192.168.1.9', state: ['FAILED'] },
      ]),
      local,
    ),
    want,
  );
});
test('Windows and macOS report established connections with unknown bytes', () => {
  for (const [os, text] of [
    ['win32', '192.168.0.1 54218 203.0.113.8 443'],
    ['darwin', 'tcp4 0 0 192.168.0.1.52631 203.0.113.8.443 ESTABLISHED'],
  ]) {
    const vals = sockets(os, text);
    assert.deepEqual([...vals.values()], [{ host: '203.0.113.8', sent: null, port: 443 }]);
    const t = new LocalTraffic();
    t.sample(vals, 100);
    t.sample(vals, 200);
    assert.equal(t.flows(0).length, 1);
  }
});
test('no historical bytes, duplicate counts, LAN peers or sampling-induced telemetry', () => {
  const t = new LocalTraffic();
  for (let i = 0; i < 12; i++)
    t.sample(
      sockets(
        'linux',
        '0 0 10.1.1.3:3212 203.0.113.3:443 sk:abcd bytes_sent:' +
          (10000000 + i * 10) +
          '\n0 0 10.1.1.3:4212 10.1.1.7:443 sk:123 bytes_sent:333',
      ),
      i * 5000,
    );
  const flows = t.flows(0);
  assert.equal(flows.length, 1);
  assert.equal(flows[0].bytes, 110);
  assert.notEqual(classify(flows)[0].status, 'Telemetry');
  assert.equal(t.flows(56000).length, 0);
});
test('NetFlow v5 filters inbound and local records and rejects short packets', () => {
  const buf = Buffer.alloc(24 + 48 * 3);
  buf.writeUInt16BE(5);
  buf.writeUInt16BE(3, 2);
  buf.writeUInt32BE(6000, 4);
  for (const offset of [24, 72, 120]) {
    buf.set([192, 168, 1, 2, 203, 0, 113, 6], offset);
    buf.writeUInt32BE(71, offset + 20);
    buf.writeUInt32BE(5000, offset + 28);
  }
  buf.set([192, 168, 1, 8], 76);
  buf.set([203, 0, 113, 6], 120);
  const rows = netflow5(buf, 8000);
  assert.deepEqual(rows, [
    { device: '192.168.1.2', host: '203.0.113.6', ts: 7000, bytes: 71, hints: [], tag: '' },
  ]);
  assert.equal(netflow5(buf.subarray(1)), null);
  assert.throws(() => new Gateway().start({ bind: '0.0.0.0', exporter: '192.168.1.1' }));
});
test('alert thresholds, suppression, escalation, expiry and expected hosts', () => {
  const alerts = new Alerts(),
    r = { device: 'example', host: 'host.example', index: 65, priority: 3, bytes: 800 };
  assert.equal(alerts.check([{ ...r, known: true }], 50), 0);
  assert.equal(alerts.check([r], 100), 1);
  assert.equal(alerts.check([r], 200), 0);
  assert.equal(alerts.check([{ ...r, priority: 4, status: 'Sensitive field', known: true }], 300), 1);
  assert.equal(alerts.check([{ ...r, index: 4, bytes: 5242880 }], 400), 1);
  assert.equal(alerts.check([r], 1000000), 1);
  alerts.check([], 7200000);
  assert.equal(alerts.history.length, 0);
});
test('live export refresh, anonymised signals, alert and ageing', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'egress-test-'));
  try {
    const path = join(folder, 'flows.jsonl'),
      feed = new LogFeed([path]),
      now = Date.now();
    const row = { ts: now, device: 'TV', destination: 'sensor.example', bytes_out: 512 };
    await writeFile(path, JSON.stringify(row));
    const alerts = new Alerts();
    assert.equal(alerts.check(classify((await feed.snapshot(now)).flows), now), 0);
    await writeFile(path, JSON.stringify({ ...row, uri: '/send?email=private%40example.org' }));
    const update = await feed.snapshot(now + 1000);
    assert.equal(alerts.check(classify(update.flows), now + 1000), 1);
    assert.doesNotMatch(JSON.stringify(update), /private/);
    assert.deepEqual((await feed.snapshot(now + 910000)).flows, []);
  } finally {
    await rm(folder, { recursive: true });
  }
});
test('six regularly timed connections without byte counts trigger a cautious warning', () => {
  const result = classify(
    Array.from({ length: 6 }, (_, i) => ({
      device: 'This computer',
      host: '203.0.113.1',
      bytes: null,
      ts: 1000 + i * 60000,
      hints: [],
      tag: '',
    })),
  );
  const alerts = new Alerts();
  assert.equal(alerts.check(result, 400000), 1);
  assert.match(alerts.history[0].signal, /size unknown/);
});
