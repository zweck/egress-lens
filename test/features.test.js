import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  MODEL_FEATURES,
  FEATURE_NAMES,
  pairFeatures,
  featureVector,
  modelVector,
} from '../web/features.js';

const flow = (o = {}) => ({
  device: 'TV',
  host: 'relay.example',
  ts: 1000,
  bytes: 100,
  hints: [],
  tag: '',
  ...o,
});
const series = (n, gap, o = {}) => Array.from({ length: n }, (_, i) => flow({ ...o, ts: 1000 + i * gap }));
const one = (flows, opts) => pairFeatures(flows, opts)[0];

test('features module is browser-safe (no node: imports)', () => {
  const source = readFileSync(new URL('../web/features.js', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /from\s+['"]node:|import\s*\(\s*['"]node:|require\s*\(/);
});

test('groups by (device, host) and keeps first-appearance order', () => {
  const pairs = pairFeatures([
    flow({ device: 'TV', host: 'a.example' }),
    flow({ device: 'Phone', host: 'a.example' }),
    flow({ device: 'TV', host: 'a.example', ts: 2000 }),
    flow({ device: 'TV', host: 'b.example' }),
  ]);
  assert.deepEqual(
    pairs.map((p) => [p.device, p.host, p.count]),
    [
      ['TV', 'a.example', 2],
      ['Phone', 'a.example', 1],
      ['TV', 'b.example', 1],
    ],
  );
});

test('byte aggregation handles missing bytes; first/last/count are over sorted timestamps', () => {
  const p = pairFeatures([
    flow({ ts: 3000, bytes: 300 }),
    flow({ ts: 1000, bytes: null }),
    flow({ ts: 2000, bytes: 100 }),
  ])[0];
  assert.equal(p.first, 1000);
  assert.equal(p.last, 3000);
  assert.equal(p.count, 3);
  assert.equal(p.bytes, 400);
  assert.equal(p.missing, 1);
  assert.equal(p.stats.medianBytes, 200);
  assert.equal(p.features.medianBytes, 200);
  assert.equal(p.features.maxBytes, 300);
  assert.equal(p.features.totalBytes, 400);
  assert.equal(p.features.bytesKnownFraction, 2 / 3);
  assert.equal(p.features.flowCount, 3);
  assert.equal(p.features.spanSeconds, 2);

  const none = one([flow({ bytes: null }), flow({ ts: 2000, bytes: null })]);
  assert.equal(none.bytes, null);
  assert.equal(none.missing, 2);
  assert.equal(none.features.medianBytes, 0);
  assert.equal(none.features.maxBytes, 0);
  assert.equal(none.features.totalBytes, 0);
  assert.equal(none.features.bytesKnownFraction, 0);
});

test('regular reflects cadence, jitter tolerance, gap count and the 3 s floor', () => {
  // 4 flows at 60 s with gaps 60, 63, 57 s: median 60, all within 15 %.
  assert.equal(one([flow({ ts: 0 }), flow({ ts: 60000 }), flow({ ts: 123000 }), flow({ ts: 180000 })]).features.regular, 1);
  assert.equal(one(series(4, 60000)).features.regular, 1);
  // fewer than 4 flows (only 2 gaps) is never regular.
  assert.equal(one(series(3, 60000)).features.regular, 0);
  // irregular gaps: median 60, only one gap within 15 %.
  assert.equal(
    one([flow({ ts: 0 }), flow({ ts: 10000 }), flow({ ts: 70000 }), flow({ ts: 270000 })]).features.regular,
    0,
  );
  // 4 flows but a single outlier gap below the 80 % agreement rule.
  assert.equal(
    one([flow({ ts: 0 }), flow({ ts: 60000 }), flow({ ts: 120000 }), flow({ ts: 260000 })]).features.regular,
    0,
  );
  // sub-3 s cadence is not "regular" even when perfectly periodic.
  assert.equal(one(series(5, 1000)).features.regular, 0);
  assert.equal(one(series(5, 1000)).features.regularity, 1);
});

test('repeated and smallUploads boundaries (8192 bytes, 80 % known coverage)', () => {
  assert.equal(one(series(4, 60000)).features.repeated, 1);
  assert.equal(one(series(3, 60000)).features.repeated, 0);

  const med8192 = one([flow({ bytes: 8192 }), flow({ ts: 2000, bytes: 8192 }), flow({ ts: 3000, bytes: 8192 })]);
  assert.equal(med8192.features.smallUploads, 1);
  const med8193 = one([flow({ bytes: 8193 }), flow({ ts: 2000, bytes: 8193 }), flow({ ts: 3000, bytes: 8193 })]);
  assert.equal(med8193.features.smallUploads, 0);

  // 4 of 5 known (80 %) with tiny uploads -> small; 3 of 5 (60 %) -> not small.
  const cover80 = pairFeatures([
    flow({ bytes: 100 }),
    flow({ ts: 2000, bytes: 100 }),
    flow({ ts: 3000, bytes: 100 }),
    flow({ ts: 4000, bytes: 100 }),
    flow({ ts: 5000, bytes: null }),
  ])[0];
  assert.equal(cover80.features.bytesKnownFraction, 0.8);
  assert.equal(cover80.features.smallUploads, 1);
  const cover60 = pairFeatures([
    flow({ bytes: 100 }),
    flow({ ts: 2000, bytes: 100 }),
    flow({ ts: 3000, bytes: 100 }),
    flow({ ts: 4000, bytes: null }),
    flow({ ts: 5000, bytes: null }),
  ])[0];
  assert.equal(cover60.features.smallUploads, 0);
});

test('telemetry and service terms match the old model regexes', () => {
  const term = (host, name) => one([flow({ host })]).features[name];
  for (const host of [
    'metrics.example',
    'insights.example',
    'events.example',
    'beacon.example',
    'analytics.example',
    'telemetry.example',
    'tracking.example',
    'diagnostics.example',
    'crashlytics.example',
    'stats.example',
    'collect.example',
    'pixel.example',
    'a.metrics.example',
    'metrics',
    'my-metrics-host.example',
  ])
    assert.equal(term(host, 'telemetryTerm'), 1, host);
  for (const host of ['mymetrics.example', 'event.example', 'statistics.example', 'pixels.example', 'relay.example'])
    assert.equal(term(host, 'telemetryTerm'), 0, host);

  for (const host of [
    'ntp.example',
    'time.example',
    'dns.example',
    'update.example',
    'updates.example',
    'cdn.example',
    'ocsp.example',
    'backup.example',
    'time.audio.example',
  ])
    assert.equal(term(host, 'serviceTerm'), 1, host);
  for (const host of ['times.example', 'updatex.example', 'ocspx.example', 'relay.example'])
    assert.equal(term(host, 'serviceTerm'), 0, host);
});

test('hasSensitiveHint, labelledSensitive, ipLiteral, hasJa3', () => {
  assert.equal(one([flow({ hints: ['credential'] })]).features.hasSensitiveHint, 1);
  assert.equal(one([flow({ tag: 'location' })]).features.hasSensitiveHint, 1);
  assert.equal(one([flow()]).features.hasSensitiveHint, 0);
  assert.deepEqual(one([flow({ hints: ['credential', 'email format'], tag: 'location' })]).hints, [
    'credential',
    'email format',
  ]);

  assert.equal(one([flow({ label: 'sensitive' })]).features.labelledSensitive, 1);
  for (const label of ['suspect', 'telemetry', 'expected', 'benign', undefined])
    assert.equal(one([flow({ label })]).features.labelledSensitive, 0, String(label));

  assert.equal(one([flow({ host: '203.0.113.42' })]).features.ipLiteral, 1);
  assert.equal(one([flow({ host: 'metrics.example' })]).features.ipLiteral, 0);
  assert.equal(one([flow({ host: 'printer' })]).features.ipLiteral, 1);

  assert.equal(one([flow({ ja3: 'a'.repeat(32) })]).features.hasJa3, 1);
  assert.equal(one([flow()]).features.hasJa3, 0);
});

test('known uses exact host match with device exact or *; rare spans the whole flow set', () => {
  const flows = [
    flow({ device: 'TV', host: 'relay.example' }),
    flow({ device: 'Phone', host: 'relay.example' }),
    flow({ device: 'TV', host: 'evilrelay.example' }),
    flow({ device: 'TV', host: 'solo.example' }),
  ];
  const pairs = pairFeatures(flows, {
    trust: [
      { device: 'TV', host: 'relay.example' },
      { device: '*', host: 'solo.example' },
    ],
  });
  const byKey = Object.fromEntries(pairs.map((p) => [p.device + '|' + p.host, p]));
  assert.equal(byKey['TV|relay.example'].known, true);
  assert.equal(byKey['TV|relay.example'].features.known, 1);
  assert.equal(byKey['Phone|relay.example'].known, false);
  assert.equal(byKey['TV|evilrelay.example'].known, false);
  assert.equal(byKey['TV|solo.example'].known, true);

  assert.equal(byKey['TV|relay.example'].rare, false);
  assert.equal(byKey['Phone|relay.example'].rare, false);
  assert.equal(byKey['TV|evilrelay.example'].rare, true);
  assert.equal(byKey['TV|solo.example'].rare, true);
});

test('modelVector and featureVector follow the declared names', () => {
  assert.deepEqual(MODEL_FEATURES, ['telemetryTerm', 'regular', 'repeated', 'smallUploads', 'serviceTerm']);
  assert.ok(FEATURE_NAMES.length >= 19);
  for (const name of [
    'telemetryTerm',
    'serviceTerm',
    'regular',
    'repeated',
    'smallUploads',
    'hasSensitiveHint',
    'labelledSensitive',
    'known',
    'rare',
    'ipLiteral',
    'hasJa3',
    'flowCount',
    'totalBytes',
    'medianBytes',
    'maxBytes',
    'bytesKnownFraction',
    'intervalSeconds',
    'regularity',
    'spanSeconds',
  ])
    assert.ok(FEATURE_NAMES.includes(name), name);

  // Old formula on model inputs: [1, telemetry, regular, count>=4, small, service].
  const tele = one(series(4, 60000, { host: 'metrics.example', bytes: 100 }));
  assert.deepEqual(modelVector(tele), [1, 1, 1, 1, 1, 0]);
  const service = one(series(4, 60000, { host: 'time.example', bytes: 100 }));
  assert.deepEqual(modelVector(service), [1, 0, 1, 1, 1, 1]);
  const quiet = one(
    Array.from({ length: 8 }, (_, i) => flow({ host: 'relay.example', ts: 1000 + i * i * 7000, bytes: 50000 })),
  );
  assert.deepEqual(quiet.features.regular, 0);
  assert.equal(quiet.features.repeated, 1);
  assert.equal(quiet.features.smallUploads, 0);
  assert.deepEqual(modelVector(quiet), [1, 0, 0, 1, 0, 0]);
  const single = one([flow({ host: 'relay.example', bytes: 20000 })]);
  assert.deepEqual(modelVector(single), [1, 0, 0, 0, 0, 0]);

  for (const p of [tele, service, quiet, single]) {
    assert.equal(featureVector(p).length, FEATURE_NAMES.length);
    assert.deepEqual(
      featureVector(p),
      FEATURE_NAMES.map((n) => p.features[n]),
    );
    for (const v of featureVector(p)) assert.equal(typeof v, 'number');
    for (const n of FEATURE_NAMES) assert.ok(Number.isFinite(p.features[n]), n);
  }
});

test('pairFeatures is deterministic and never mutates its input', () => {
  const flows = [
    flow({ ts: 5000, bytes: null, hints: ['credential'] }),
    flow({ ts: 1000, bytes: 300, tag: 'location' }),
    flow({ ts: 1000, device: 'Phone', host: 'metrics.example', bytes: 50, ja3: 'b'.repeat(32) }),
    flow({ ts: 9000, bytes: 300 }),
  ];
  flows[0].hints.push('email format');
  const before = JSON.stringify(flows);
  const trust = [{ device: '*', host: 'relay.example' }];
  const trustBefore = JSON.stringify(trust);
  const a = pairFeatures(flows, { trust });
  const b = pairFeatures(flows, { trust });
  assert.deepEqual(a, b);
  assert.equal(JSON.stringify(flows), before);
  assert.equal(JSON.stringify(trust), trustBefore);
  assert.deepEqual(
    a[0].hints,
    ['credential', 'email format'],
  );
  assert.deepEqual(
    flows.map((f) => f.ts),
    [5000, 1000, 1000, 9000],
  );
  assert.deepEqual(pairFeatures([]), []);
});
