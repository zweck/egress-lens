import test from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import {
  addressValue,
  basicAddress,
  networkDirectory,
  networkActivity,
  advisoryStatus,
  activitySummary,
  threatScan,
} from '../web/reputation.js';
import { parse } from '../web/parse.js';

const stamp = '2026-01-01T12:00:00Z';
const now = Date.parse(stamp);
function rows(width, boundaries) {
  const result = Buffer.alloc(boundaries.length * (width + 4));
  let offset = 0;
  for (const [ip, index] of boundaries) {
    const hex = addressValue(ip)
      .value.toString(16)
      .padStart(width * 2, '0');
    result.write(hex, offset, 'hex');
    result.writeUInt32BE(index, offset + width);
    offset += width + 4;
  }
  return result;
}
async function smallDirectory() {
  const v4 = rows(4, [
    ['1.1.1.0', 1],
    ['1.1.2.0', 0],
    ['8.8.8.0', 2],
    ['8.8.8.3', 0],
  ]);
  const v6 = rows(16, [
    ['2606:4700::100', 1],
    ['2606:4700::200', 0],
  ]);
  const header = Buffer.alloc(8);
  header.writeUInt32BE(v4.length);
  header.writeUInt32BE(v6.length, 4);
  const metadata = Buffer.from(
    JSON.stringify({
      owners: [null, [64513, 'GB', 'TEST - Example operator'], [64514, '', 'Other']],
      asns: [64514],
      dates: {
        dropAS: stamp,
        v4: '2026-01-01',
        v6: '2026-01-01',
        drop4: stamp,
        drop6: stamp,
        aws: '2026-01-01',
      },
      cloud: [
        ['1.1.0.0/16', 'AWS', 'test-1', 'AMAZON'],
        ['1.1.1.0/24', 'AWS', 'test-1', 'EXAMPLE'],
      ],
      drop: [['1.1.1.255/32'], ['2606:4700::100/128']],
    }),
  );
  return networkDirectory(gzipSync(Buffer.concat([header, v4, v6, metadata])).toString('base64'));
}

test('IP parser accepts only address literals and recognises special ranges', () => {
  for (const invalid of [
    'user@1.1.1.1',
    'www.example.org',
    '10.1.1.256',
    '000.1.1.1',
    'x::1',
    '2001::1%wifi',
    '::1/foo',
    '[1.1.1.1]',
    '12345',
    '',
  ])
    assert.equal(basicAddress(invalid), null);
  assert.equal(basicAddress('::ffff:192.168.0.1').special, 'Private network');
  assert.equal(basicAddress('[2001:db8::4]').special, 'Documentation');
  assert.equal(basicAddress('203.0.113.254').special, 'Documentation');
  assert.equal(basicAddress('127.0.0.1').special, 'Loopback');
  assert.equal(basicAddress('fe80::3').special, 'Link-local');
});

test('binary search respects IPv4 boundaries, gaps and non-CIDR ranges', async () => {
  const db = await smallDirectory();
  assert.equal(db.resolve('1.1.0.255').asn, undefined);
  assert.equal(db.resolve('1.1.1.0').operator, 'Example operator');
  assert.equal(db.resolve('1.1.1.255').range, '1.1.1.0/24');
  assert.equal(db.resolve('1.1.2.0').asn, undefined);
  assert.equal(db.resolve('8.8.8.2').range, '8.8.8.0 – 8.8.8.2');
  assert.equal(db.resolve('8.8.8.3').asn, undefined);
  assert.equal(db.resolve('host.example.com'), null);
});

test('IPv6 uses all 128 bits including the low-order boundary', async () => {
  const db = await smallDirectory();
  assert.equal(db.resolve('2606:4700::ff').asn, undefined);
  assert.equal(db.resolve('[2606:4700::100]').range, '2606:4700::100/120');
  assert.equal(db.resolve('2606:4700::1ff').asn, 64513);
  assert.equal(db.resolve('2606:4700::200').asn, undefined);
  assert.equal(advisoryStatus(db.resolve('2606:4700::100'), now), 'Listed');
  assert.equal(advisoryStatus(db.resolve('2606:4700::101'), now), 'No match');
});

test('cloud ranges and list matches are independent of one another and old advisories expire', async () => {
  const db = await smallDirectory();
  const listed = db.resolve('1.1.1.255');
  assert.equal(listed.cloud.cidr, '1.1.1.0/24');
  assert.deepEqual(listed.cloud.services, ['EXAMPLE']);
  assert.equal(advisoryStatus(listed, now), 'Listed');
  assert.equal(advisoryStatus(listed, now + 73 * 3600000), 'Outdated');
  assert.equal(advisoryStatus(db.resolve('1.1.1.0'), now), 'No match');
  assert.equal(advisoryStatus(db.resolve('192.0.2.20'), now), 'Unavailable');
  assert.equal(advisoryStatus({ dropDate: 'invalid' }, now), 'Outdated');
});

test('aggregate by observed IP and ASN across devices without inferring a DNS match', async () => {
  const db = await smallDirectory();
  const rows = [
    { device: 'A', host: 'app.example.org', ip: '1.1.1.1', ts: 0, bytes: 5, port: 443 },
    { device: 'A', host: 'app.example.org', ip: '1.1.1.2', ts: 500, bytes: null, port: 443 },
    { device: 'B', host: '1.1.1.1', ts: 100000, bytes: 10 },
    { device: 'C', host: 'app.example.org', ts: 100000, bytes: 700 },
  ];
  const { byIP, byAS, byPair } = networkActivity(rows, db.resolve);
  assert.equal(byIP.size, 2);
  assert.equal(byAS.get(64513).bytes, 15);
  assert.equal(byAS.get(64513).missing, true);
  assert.equal(byAS.get(64513).ips.size, 2);
  assert.equal(byIP.get('1.1.1.1').devices.size, 2);
  assert.equal(byPair.get('["A","app.example.org"]').size, 2);
  assert.equal(byPair.has('["C","app.example.org"]'), false);
  assert.deepEqual(activitySummary(rows.slice(0, 3), 30), {
    minutes: 2,
    measured: 2,
    total: 15,
    peak: 10,
    share: 0.5,
    protocols: ['443'],
  });
  assert.equal(activitySummary([rows[1]], 0).peak, null);
});

test('imports retain server IPs alongside hostnames without including request bodies', () => {
  const file = {
    log: {
      entries: [
        {
          startedDateTime: stamp,
          serverIPAddress: '1.1.1.1',
          request: { url: 'https://app.example.org/', bodySize: 2 },
        },
      ],
    },
  };
  const [f] = parse([JSON.stringify(file)], { inspectBodies: true }).flows;
  assert.equal(f.ip, '1.1.1.1');
  assert.equal(f.host, 'app.example.org');
  const [other] = parse([
    JSON.stringify({
      device: 'A',
      timestamp: stamp,
      dest_ip: '1.1.1.2',
      host: 'app.example.org',
      bytes_out: 12,
    }),
  ]).flows;
  assert.equal(other.ip, '1.1.1.2');
  assert.equal(other.payloads, undefined);
});

test('threat scan distinguishes range and ASN evidence, expires both, and groups TCP mail by source', async () => {
  const db = await smallDirectory();
  const flows = ['1.1.1.255', '8.8.8.1', '1.1.1.1'].map((host) => ({ host, device: 'phone' }));
  const result = threatScan(flows, db.resolve, now);
  assert.equal(result.findings.length, 2);
  assert.match([...result.findings[0].evidence][0], /DROP .*1.1.1.255\/32/);
  assert.match([...result.findings[1].evidence][0], /ASN-DROP .*64514/);
  assert.equal(threatScan(flows, db.resolve, now + 73 * 3600000).findings.length, 0);
  const mail = Array.from({ length: 5 }, (_, i) => ({
    device: 'desktop',
    host: '1.1.1.' + (i + 1),
    proto: 'tcp',
    port: 25,
  }));
  const other = [
    { ...mail[0], device: 'laptop' },
    { ...mail[0], device: 'phone', proto: 'udp' },
  ];
  const combined = threatScan([...mail, ...mail, ...other], db.resolve, now);
  assert.equal(combined.findings.length, 6);
  assert.match([...combined.findings[0].evidence][0], /bulk mail .*5 destinations/);
  assert.match([...combined.findings[5].evidence][0], /Direct mail/);
});
