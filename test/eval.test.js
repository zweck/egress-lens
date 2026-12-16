import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  confusion,
  confusionAtThreshold,
  rocAuc,
  brier,
  calibration,
  perDevice,
} from '../eval/metrics.js';
import { evaluateFlows, evaluateText } from '../eval/evaluate.js';
import { parse } from '../web/parse.js';
import { classify } from '../web/model.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const jsonl = (rows) => rows.map((r) => JSON.stringify(r)).join('\n');
const base = Date.UTC(2026, 11, 15, 8, 0, 0);
const iso = (sec) => new Date(base + sec * 1000).toISOString().replace('.000Z', 'Z');
const approx = (actual, expected, eps = 1e-12) =>
  assert.ok(
    typeof actual === 'number' && Math.abs(actual - expected) <= eps,
    `${actual} is not within ${eps} of ${expected}`,
  );
const flowRows = (device, destination, n, gapSec, bytes, label) =>
  Array.from({ length: n }, (_, i) => ({
    timestamp: iso(i * gapSec),
    device,
    destination,
    bytes_out: bytes,
    sensitive_category: '',
    label,
  }));

test('confusion matrix, precision, recall, F1 and FPR on a hand-computed set', () => {
  // labels: T T F F F ; scores at threshold 60 -> predicted T F T F F ; TP=1 FN=1 FP=1 TN=2
  const m = confusionAtThreshold([true, true, false, false, false], [90, 40, 70, 20, 30], 60);
  assert.deepEqual(m, {
    threshold: 60,
    count: 5,
    tp: 1,
    fp: 1,
    tn: 2,
    fn: 1,
    precision: 0.5,
    recall: 0.5,
    f1: 0.5,
    fpr: 1 / 3,
    accuracy: 0.6,
  });
  // score exactly at the threshold counts as predicted positive; just below does not.
  assert.equal(confusionAtThreshold([true], [60], 60).tp, 1);
  assert.equal(confusionAtThreshold([true], [59.999], 60).fn, 1);
  // Undefined ratios are null, never 0.
  const zeros = confusion([false, false], [false, false]);
  assert.equal(zeros.precision, null);
  assert.equal(zeros.recall, null);
  assert.equal(zeros.f1, null);
  assert.equal(zeros.fpr, 0);
  assert.equal(zeros.accuracy, 1);
  const empty = confusion([], []);
  assert.equal(empty.count, 0);
  assert.equal(empty.accuracy, null);
});

test('ROC-AUC: perfect separation, all ties, an intermediate case and tie averaging', () => {
  assert.equal(rocAuc([false, false, true, true], [10, 40, 70, 90]), 1);
  assert.equal(rocAuc([true, false, true, false], [50, 50, 50, 50]), 0.5);
  // positives 50 and 90 vs negatives 40 and 70: 3 of 4 pairs ordered correctly.
  assert.equal(rocAuc([true, true, false, false], [50, 90, 40, 70]), 0.75);
  // tied scores get average ranks: positives at 50,50 vs negative 50 and 20.
  assert.equal(rocAuc([true, true, false, false], [50, 50, 50, 20]), 0.75);
  assert.equal(rocAuc([true, true], [10, 20]), null);
  assert.equal(rocAuc([false, false], [10, 20]), null);
});

test('Brier score on known predictions', () => {
  assert.equal(brier([true, false], [1, 0]), 0);
  assert.equal(brier([true, false], [0, 1]), 1);
  assert.equal(brier([true, false], [0.5, 0.5]), 0.25);
  approx(brier([true, false], [0.9, 0.2]), 0.025);
  assert.equal(brier([], []), null);
});

test('calibration bins: boundaries, means, positive rates and counts sum to pair count', () => {
  const labels = [true, false, true, false, true, false];
  const probs = [0.05, 0.05, 0.95, 0.95, 1, 0.1];
  const table = calibration(labels, probs);
  assert.equal(table.length, 10);
  assert.deepEqual(Object.keys(table[0]), ['lo', 'hi', 'count', 'meanScore', 'positiveRate']);
  assert.equal(table.reduce((n, b) => n + b.count, 0), labels.length);
  // bin 0: [0, 0.1) holds 0.05, 0.05
  assert.equal(table[0].lo, 0);
  approx(table[0].hi, 0.1);
  assert.equal(table[0].count, 2);
  approx(table[0].meanScore, 0.05);
  assert.equal(table[0].positiveRate, 0.5);
  // bin 1: [0.1, 0.2) holds 0.1 (lower bound inclusive)
  assert.equal(table[1].count, 1);
  assert.equal(table[1].positiveRate, 0);
  // bin 9: [0.9, 1.0] holds 0.95, 0.95 and 1 (upper bound inclusive)
  assert.equal(table[9].hi, 1);
  assert.equal(table[9].count, 3);
  assert.equal(table[9].meanScore, (0.95 + 0.95 + 1) / 3);
  approx(table[9].positiveRate, 2 / 3);
  // empty bins report counts of 0 and null rates
  assert.equal(table[4].count, 0);
  assert.equal(table[4].meanScore, null);
  assert.equal(table[4].positiveRate, null);
});

test('per-device FPR covers only devices with a clean pair and carries counts', () => {
  const rows = perDevice([
    { device: 'TV', gold: true, predicted: true },
    { device: 'TV', gold: false, predicted: false },
    { device: 'Phone', gold: false, predicted: true },
    { device: 'Phone', gold: false, predicted: false },
    { device: 'Tablet', gold: true, predicted: false },
  ]);
  assert.deepEqual(rows, [
    { device: 'Phone', pairs: 2, clean: 2, concerning: 0, falsePositives: 1, fpr: 0.5 },
    { device: 'TV', pairs: 2, clean: 1, concerning: 1, falsePositives: 0, fpr: 0 },
  ]);
});

test('evaluateFlows: hand-computed tiny labelled set with exact confusion metrics', () => {
  const rows = [
    ...flowRows('TV', 'metrics.one.example', 4, 60, 100, 'telemetry'), // index 99, positive -> TP
    ...flowRows('TV', 'quiet.two.example', 1, 60, 50, 'benign'), // index 8, negative -> TN
    ...flowRows('TV', 'time.three.example', 4, 60, 100, 'expected'), // index 23, negative -> TN
    ...flowRows('TV', 'beacon.four.example', 1, 60, 50, 'suspect'), // index 78, positive -> TP
    ...flowRows('TV', 'unknown.five.example', 1, 60, 50000, 'suspect'), // index 1, positive -> FN
    ...flowRows('TV', 'telemetry.six.example', 4, 60, 20000, 'benign'), // index 93, negative -> FP
  ];
  const { flows } = parse([jsonl(rows)]);
  const report = evaluateFlows(flows, { threshold: 60 });
  assert.deepEqual(report.pairCounts, { total: 6, positive: 3, negative: 3, mixed: 0, ignored: 0 });
  assert.deepEqual(report.byGoldClass, {
    expected: 1,
    benign: 2,
    telemetry: 1,
    sensitive: 0,
    suspect: 2,
  });
  assert.equal(report.score.tp, 2);
  assert.equal(report.score.fp, 1);
  assert.equal(report.score.tn, 2);
  assert.equal(report.score.fn, 1);
  assert.equal(report.score.count, 6);
  approx(report.score.precision, 2 / 3);
  approx(report.score.recall, 2 / 3);
  approx(report.score.f1, 2 / 3);
  approx(report.score.fpr, 1 / 3);
  approx(report.score.accuracy, 4 / 6);
  // Evidence-rule layer has the same confusion on this set (see comments above).
  assert.equal(report.evidence.tp, 2);
  assert.equal(report.evidence.fp, 1);
  assert.equal(report.evidence.tn, 2);
  assert.equal(report.evidence.fn, 1);
  // AUC and Brier checked against the hand-mapped pairs, independent of result order.
  const mapped = [
    { score: 99, y: true },
    { score: 8, y: false },
    { score: 23, y: false },
    { score: 78, y: true },
    { score: 1, y: true },
    { score: 93, y: false },
  ];
  approx(report.auc, 5 / 9);
  const expectedBrier =
    mapped.reduce((sum, p) => sum + (p.score / 100 - (p.y ? 1 : 0)) ** 2, 0) / mapped.length;
  approx(report.brier, expectedBrier);
  assert.equal(
    report.calibration.reduce((n, b) => n + b.count, 0),
    6,
  );
  assert.deepEqual(
    report.perDevice.map((d) => d.device),
    ['TV'],
  );
  assert.equal(report.perDevice[0].clean, 3);
  assert.equal(report.perDevice[0].concerning, 3);
  assert.equal(report.perDevice[0].falsePositives, 1);
});

test('JSONL and CSV labelled parsing agree; invalid labels are dropped, unlabelled pairs ignored', () => {
  const rows = [
    ...flowRows('TV', 'metrics.alpha.example', 4, 60, 100, 'telemetry'),
    ...flowRows('TV', 'quiet.beta.example', 1, 60, 50, 'expected'),
    {
      timestamp: iso(0),
      device: 'TV',
      destination: 'mixed.gamma.example',
      bytes_out: 100,
      sensitive_category: '',
      label: 'expected',
    },
    {
      timestamp: iso(30),
      device: 'TV',
      destination: 'mixed.gamma.example',
      bytes_out: 100,
      sensitive_category: '',
      label: 'suspect',
    },
    {
      timestamp: iso(0),
      device: 'TV',
      destination: 'unlabelled.delta.example',
      bytes_out: 50,
      sensitive_category: '',
      label: '',
    },
    {
      timestamp: iso(0),
      device: 'TV',
      destination: 'badlabel.epsilon.example',
      bytes_out: 50,
      sensitive_category: '',
      label: 'bogus',
    },
  ];
  const csvLines = [
    'timestamp,device,destination,bytes_out,sensitive_category,label',
    ...rows.map((r) =>
      [r.timestamp, r.device, r.destination, r.bytes_out, r.sensitive_category, r.label].join(','),
    ),
  ].join('\n');
  const fromJsonl = evaluateText(jsonl(rows), { threshold: 60 });
  const fromCsv = evaluateText(csvLines, { threshold: 60 });
  assert.equal(fromJsonl.flows.length, rows.length);
  assert.equal(fromCsv.flows.length, rows.length);
  assert.deepEqual(fromJsonl.stats, { read: rows.length, invalid: 0, excluded: 0, unmatched: 0 });
  assert.deepEqual(fromCsv.stats, fromJsonl.stats);
  assert.deepEqual(fromCsv.report, fromJsonl.report);

  const r = fromJsonl.report;
  assert.deepEqual(r.pairCounts, { total: 5, positive: 1, negative: 1, mixed: 1, ignored: 2 });
  assert.deepEqual(r.byGoldClass, {
    expected: 2,
    benign: 0,
    telemetry: 1,
    sensitive: 0,
    suspect: 1,
  });
  // mixed pair is excluded from the primary metrics; only alpha (TP) and beta (TN) are scored.
  assert.equal(r.score.count, 2);
  assert.equal(r.score.tp, 1);
  assert.equal(r.score.fp, 0);
  assert.equal(r.score.tn, 1);
  assert.equal(r.score.fn, 0);
  assert.equal(r.score.precision, 1);
  assert.equal(r.score.recall, 1);

  const flows = fromJsonl.flows;
  const byHost = Object.fromEntries(flows.map((f) => [f.host, f]));
  assert.equal(byHost['metrics.alpha.example'].label, 'telemetry');
  assert.equal(byHost['unlabelled.delta.example'].label, undefined);
  assert.equal('label' in byHost['unlabelled.delta.example'], false);
  assert.equal(byHost['badlabel.epsilon.example'].label, undefined);
  assert.equal('label' in byHost['badlabel.epsilon.example'], false);
});

test('empty-trust scoring: an expected-labelled flow is never suppressed by a trust rule', () => {
  const rows = flowRows('TV', 'metrics.alpha.example', 4, 60, 100, 'expected');
  const { flows } = parse([jsonl(rows)]);
  // With empty trust the model does not treat the expected label as a trust rule ...
  const empty = classify(flows, []);
  assert.equal(empty.length, 1);
  assert.equal(empty[0].known, false);
  assert.equal(empty[0].status, 'Telemetry');
  assert.equal(empty[0].index, 99);
  // ... whereas a real trust rule would have marked the pair as known.
  const trusted = classify(flows, [{ device: 'TV', host: 'metrics.alpha.example' }]);
  assert.equal(trusted[0].known, true);

  const report = evaluateText(jsonl(rows), { threshold: 60 }).report;
  assert.deepEqual(report.pairCounts, { total: 1, positive: 0, negative: 1, mixed: 0, ignored: 0 });
  // It is counted as a false positive, not excused or dropped.
  assert.equal(report.score.tp, 0);
  assert.equal(report.score.fp, 1);
  assert.equal(report.score.tn, 0);
  assert.equal(report.score.fn, 0);
  assert.equal(report.evidence.fp, 1);
});

test('parse retains label, ja3, port and proto when valid and omits them when absent', () => {
  const rows = [
    {
      timestamp: iso(0),
      device: 'TV',
      destination: 'metrics.one.example',
      bytes_out: 100,
      label: 'telemetry',
      ja3: 'A'.repeat(32),
      dest_port: '443',
      proto: 'TCP',
    },
    {
      timestamp: iso(60),
      device: 'TV',
      destination: 'metrics.two.example',
      bytes_out: 100,
      label: 'weird',
      ja3: 'xyz',
      dest_port: 0,
      proto: 'not a proto',
    },
  ];
  const { flows } = parse([jsonl(rows)]);
  assert.equal(flows[0].label, 'telemetry');
  assert.equal(flows[0].ja3, 'a'.repeat(32));
  assert.equal(flows[0].port, 443);
  assert.equal(flows[0].proto, 'tcp');
  for (const key of ['label', 'ja3', 'port', 'proto'])
    assert.equal(key in flows[1], false, key);

  // Grouped records: single label wins, conflicting labels become mixed, first valid ja3/port/proto kept.
  const zeekBase = { ts: 1711111111, uid: 'z1', 'id.orig_h': '10.0.0.4', 'id.resp_h': '203.0.113.28' };
  const grouped = parse([
    jsonl([
      { ...zeekBase, orig_bytes: 87, label: 'telemetry', 'id.resp_p': 443, proto: 'tcp' },
      {
        ...zeekBase,
        server_name: 'm.example',
        label: 'expected',
        tls: { ja3: { hash: 'B'.repeat(32) } },
        'id.resp_p': 8443,
        proto: 'udp',
      },
    ]),
  ]).flows;
  assert.equal(grouped.length, 1);
  assert.equal(grouped[0].label, 'mixed');
  assert.equal(grouped[0].ja3, 'b'.repeat(32));
  assert.equal(grouped[0].port, 443);
  assert.equal(grouped[0].proto, 'tcp');

  const sameLabel = parse([
    jsonl([
      { ...zeekBase, uid: 'z2', orig_bytes: 87, label: 'suspect' },
      { ...zeekBase, uid: 'z2', server_name: 'm.example', label: 'suspect' },
    ]),
  ]).flows;
  assert.equal(sameLabel[0].label, 'suspect');

  // CSV with the optional columns works too.
  const csv =
    'timestamp,device,destination,bytes_out,sensitive_category,label,ja3,dest_port,proto\n' +
    `${iso(0)},TV,metrics.three.example,100,,benign,${'c'.repeat(32)},443,UDP\n`;
  const csvFlow = parse([csv]).flows[0];
  assert.equal(csvFlow.label, 'benign');
  assert.equal(csvFlow.ja3, 'c'.repeat(32));
  assert.equal(csvFlow.port, 443);
  assert.equal(csvFlow.proto, 'udp');
});

test('CLI --json on the fixture emits one deterministic JSON object with in-range metrics', () => {
  const run = (extra = []) =>
    spawnSync(
      process.execPath,
      ['eval/evaluate.js', '--data=eval/fixtures/labelled-sample.jsonl', '--json', ...extra],
      { cwd: root, encoding: 'utf8' },
    );
  const a = run();
  const b = run();
  assert.equal(a.status, 0);
  assert.equal(a.stderr, '');
  assert.equal(a.stdout, b.stdout);
  assert.equal(a.stdout.trim().split('\n').length, 1);
  const r = JSON.parse(a.stdout);
  assert.equal(r.file, 'eval/fixtures/labelled-sample.jsonl');
  assert.equal(r.threshold, 60);
  assert.deepEqual(r.parse, { read: 41, invalid: 0, excluded: 0, unmatched: 0 });
  assert.deepEqual(r.pairCounts, { total: 11, positive: 5, negative: 5, mixed: 1, ignored: 0 });
  assert.equal(r.score.tp, 3);
  assert.equal(r.score.fp, 1);
  assert.equal(r.score.tn, 4);
  assert.equal(r.score.fn, 2);
  assert.equal(r.score.count, 10);
  assert.equal(r.score.threshold, 60);
  assert.equal(r.evidence.tp, 4);
  assert.equal(r.evidence.fp, 1);
  assert.equal(r.evidence.tn, 4);
  assert.equal(r.evidence.fn, 1);
  assert.ok(Number.isFinite(r.auc) && r.auc >= 0 && r.auc <= 1);
  approx(r.auc, 0.7);
  assert.ok(Number.isFinite(r.brier) && r.brier >= 0 && r.brier <= 1);
  approx(r.brier, 0.27806);
  for (const layer of [r.score, r.evidence]) {
    for (const key of ['precision', 'recall', 'f1', 'fpr', 'accuracy'])
      assert.ok(
        layer[key] === null || (Number.isFinite(layer[key]) && layer[key] >= 0 && layer[key] <= 1),
        key,
      );
  }
  assert.equal(r.calibration.length, 10);
  assert.equal(
    r.calibration.reduce((n, bin) => n + bin.count, 0),
    r.pairCounts.positive + r.pairCounts.negative,
  );
  for (const bin of r.calibration) {
    assert.ok(Number.isInteger(bin.count) && bin.count >= 0);
    assert.ok(bin.lo >= 0 && bin.hi <= 1 && bin.lo < bin.hi);
    assert.ok(bin.meanScore === null || (bin.meanScore >= 0 && bin.meanScore <= 1));
    assert.ok(bin.positiveRate === null || (bin.positiveRate >= 0 && bin.positiveRate <= 1));
  }
  assert.deepEqual(
    r.perDevice.map((d) => d.device),
    ['Kitchen speaker', 'Living room TV', 'Office laptop', 'Studio printer'],
  );
  for (const d of r.perDevice) {
    assert.ok(d.clean >= 1);
    assert.ok(Number.isFinite(d.fpr) && d.fpr >= 0 && d.fpr <= 1);
  }
  const office = r.perDevice.find((d) => d.device === 'Office laptop');
  assert.equal(office.falsePositives, 1);
  approx(office.fpr, 0.5);

  // Human output is plain text and exits 0.
  const human = spawnSync(
    process.execPath,
    ['eval/evaluate.js', '--data=eval/fixtures/labelled-sample.jsonl'],
    { cwd: root, encoding: 'utf8' },
  );
  assert.equal(human.status, 0);
  assert.equal(human.stderr, '');
  assert.match(human.stdout, /telemetry score >= 60/);
  assert.match(human.stdout, /per-device FPR/);

  // A threshold above every score predicts nothing positive: recall 0, precision undefined.
  const hi = run(['--threshold=100']);
  assert.equal(hi.status, 0);
  const hiReport = JSON.parse(hi.stdout);
  assert.equal(hiReport.threshold, 100);
  assert.equal(hiReport.score.tp, 0);
  assert.equal(hiReport.score.fp, 0);
  assert.equal(hiReport.score.fn, 5);
  assert.equal(hiReport.score.tn, 5);
  assert.equal(hiReport.score.precision, null);
  assert.equal(hiReport.score.recall, 0);
});

test('CLI missing, unreadable or empty data exits 2 with a clear stderr message and no stack', () => {
  const run = (args) => spawnSync(process.execPath, ['eval/evaluate.js', ...args], { cwd: root, encoding: 'utf8' });
  const missing = run(['--data=/nonexistent/egress-lens-missing.jsonl', '--json']);
  assert.equal(missing.status, 2);
  assert.equal(missing.stdout, '');
  assert.match(missing.stderr, /Cannot read data file/);
  assert.doesNotMatch(missing.stderr, /\n\s+at /);

  const noData = run([]);
  assert.equal(noData.status, 2);
  assert.equal(noData.stdout, '');
  assert.match(noData.stderr, /Missing --data=/);
  assert.doesNotMatch(noData.stderr, /\n\s+at /);

  const dir = mkdtempSync(join(tmpdir(), 'egress-eval-test-'));
  try {
    const empty = join(dir, 'empty.jsonl');
    writeFileSync(empty, '');
    const r = run(['--data=' + empty, '--json']);
    assert.equal(r.status, 2);
    assert.equal(r.stdout, '');
    assert.match(r.stderr, /No labelled flows could be parsed/);
    assert.doesNotMatch(r.stderr, /\n\s+at /);

    const badJson = join(dir, 'bad.jsonl');
    writeFileSync(badJson, '{not json}\n');
    const bad = run(['--data=' + badJson, '--json']);
    assert.equal(bad.status, 2);
    assert.equal(bad.stdout, '');
    assert.match(bad.stderr, /No labelled flows could be parsed/);
    assert.doesNotMatch(bad.stderr, /\n\s+at /);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
