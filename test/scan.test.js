import test from 'node:test';
import assert from 'node:assert/strict';
import { parse, hostName, internal } from '../web/parse.js';
import { classify, parseTrust } from '../web/model.js';
import { demo, demoTrust } from '../eval/demo.js';

const json = (rows) => rows.map((row) => JSON.stringify(row)).join('\n');
const basic = {
  timestamp: '2026-05-01T14:08:00Z',
  device: 'TV',
  destination: 'relay.example',
  bytes_out: 400,
};
const zeek = { ts: 1711111111, uid: 'a', 'id.orig_h': '10.0.0.4', 'id.resp_h': '203.0.113.28' };
const analyse = (rows) => classify(parse([json(rows)]).flows);
test('synthetic demo has multiple types of evidence', () => {
  const { flows, stats } = parse([demo()]);
  const r = classify(flows, parseTrust(demoTrust));
  assert.equal(stats.invalid, 0);
  assert.equal(flows.length, 75);
  assert.equal(r.filter((x) => x.status === 'Telemetry').length, 3);
  assert.equal(r[0].status, 'Labelled data');
  assert.equal(r.find((x) => x.host.startsWith('time.')).status, 'Expected');
});
test('matches Zeek metadata across files, never adds bytes twice for same UID', () => {
  const conn = json([{ ...zeek, orig_bytes: 87 }]);
  const ssl = json([{ ...zeek, server_name: 'Sender.Example.' }]);
  const { flows } = parse([ssl, conn, conn]);
  assert.equal(flows.length, 1);
  assert.equal(flows[0].host, 'sender.example');
  assert.equal(flows[0].bytes, 87);
});
test('missed join does not invent an outbound transfer', () => {
  const { flows, stats } = parse([json([{ ...zeek, server_name: 'unknown.example' }])]);
  assert.equal(stats.unmatched, 1);
  assert.equal(flows.length, 0);
  assert.equal(analyse([{ ...zeek, orig_bytes: 43 }])[0].host, '203.0.113.28');
  assert.equal(analyse([{ ...zeek, orig_bytes: 0 }]).length, 0);
});
test('Suricata flow IDs retain integer precision, joined to TLS by source and destination', () => {
  const eve = { timestamp: basic.timestamp, src_ip: '192.168.1.4', dest_ip: '203.0.113.5' };
  const log = json(
    ['a', 'b'].flatMap((flow_id) => [
      { ...eve, event_type: 'flow', flow_id, flow: { bytes_toserver: 157 } },
      { ...eve, event_type: 'tls', flow_id, tls: { sni: flow_id + '.example' } },
    ]),
  )
    .replaceAll('"flow_id":"a"', '"flow_id":9007199254740992')
    .replaceAll('"flow_id":"b"', '"flow_id":9007199254740993');
  const { flows } = parse([log]);
  assert.equal(flows.length, 2);
  assert.deepEqual(
    flows.map((f) => f.host),
    ['a.example', 'b.example'],
  );
  assert.equal(flows[0].bytes, 157);
});
test('ignores local and inbound flows and validates IP boundaries', () => {
  for (const h of [
    '::1',
    'fe80::8',
    'fc00::1',
    '172.31.1.4',
    '192.168.2.1',
    '::ffff:10.1.1.2',
    'printer.local',
    '127.0.0.1',
    '100.64.1.1',
  ]) {
    assert.ok(internal(hostName(h)), h);
    assert.equal(analyse([{ ...basic, destination: h }]).length, 0);
  }
  for (const h of ['172.32.0.5', '2001:db8::1', '8.8.8.8']) assert.ok(!internal(hostName(h)), h);
  assert.equal(analyse([{ ...zeek, 'id.orig_h': '203.0.113.23', orig_bytes: 50 }]).length, 0);
});
test('sensitive hints survive only as classes, even with an expected host', () => {
  const rows = [
    { ...zeek, orig_bytes: 333 },
    { ...zeek, host: 'log.example', uri: '/u?token=never-display&user=a%40b.example&imei=' },
  ];
  const { flows } = parse([json(rows)]);
  const results = classify(flows, parseTrust('10.0.0.4,log.example'));
  assert.equal(results[0].status, 'Sensitive field');
  assert.ok(results[0].known);
  assert.doesNotMatch(JSON.stringify({ flows, results }), /never-display|a@b|imei/);
  assert.deepEqual(flows[0].hints, ['credential', 'email format']);
});
test('host rules use exact matching and are scoped to devices', () => {
  const { flows } = parse([
    json([basic, { ...basic, device: 'Other' }, { ...basic, destination: 'evilrelay.example' }]),
  ]);
  assert.equal(classify(flows, parseTrust('TV,relay.example')).filter((r) => r.known).length, 1);
  assert.throws(() => parseTrust('a,*.example'));
});
test('quoted CSV, malformed rows and unknown byte counts', () => {
  const { flows, stats } = parse([
    'timestamp,device,destination,bytes_out\n1711111111,"Living, TV",test.example,\nwrong,TV,endpoint.example,400\n1711111111,X,test.example,-2',
  ]);
  assert.equal(stats.invalid, 2);
  assert.equal(flows[0].device, 'Living, TV');
  assert.equal(classify(flows)[0].bytes, null);
});
test('repeated uploads are suggestions, never proof of data loss', () => {
  const r = analyse(Array.from({ length: 8 }, (_, i) => ({ ...basic, timestamp: 1700000000 + i * 90 })));
  assert.equal(r[0].status, 'Telemetry');
  assert.ok(r[0].index >= 60);
  assert.equal(analyse([{ ...basic, bytes_out: 40000000 }])[0].status, 'Review');
});
