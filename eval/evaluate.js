import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parse } from '../web/parse.js';
import { classify } from '../web/model.js';
import { confusion, confusionAtThreshold, rocAuc, brier, calibration, perDevice } from './metrics.js';

export const LABELS = ['expected', 'benign', 'telemetry', 'sensitive', 'suspect'];
const CONCERNING = new Set(['telemetry', 'sensitive', 'suspect']);
const CLEAN = new Set(['expected', 'benign']);
const EVIDENCE_STATUSES = new Set(['Labelled data', 'Sensitive field', 'Telemetry']);

function goldOf(labels) {
  if (!labels || !labels.size) return 'ignored';
  const mixed = labels.has('mixed'); // parse.js marker for grouped records with conflicting labels
  const hasClean = mixed || [...labels].some((l) => CLEAN.has(l));
  const hasConcerning = mixed || [...labels].some((l) => CONCERNING.has(l));
  if (hasClean && hasConcerning) return 'mixed';
  if (hasConcerning) return 'positive';
  if (hasClean) return 'negative';
  return 'ignored';
}

// Score parsed flows with empty trust (no label leakage) and aggregate per pair.
export function evaluateFlows(flows, { threshold = 60 } = {}) {
  if (typeof threshold !== 'number' || !Number.isFinite(threshold))
    throw Error('threshold must be a finite number');
  const results = classify(flows, []);
  const labelsByPair = new Map();
  for (const f of flows) {
    if (!f.label) continue; // unlabelled flow (absent or invalid label dropped by parse)
    const key = JSON.stringify([f.device, f.host]);
    if (!labelsByPair.has(key)) labelsByPair.set(key, new Set());
    labelsByPair.get(key).add(f.label);
  }
  const pairs = results.map((r) => {
    const key = JSON.stringify([r.device, r.host]);
    return {
      device: r.device,
      host: r.host,
      status: r.status,
      index: r.index,
      gold: goldOf(labelsByPair.get(key)),
    };
  });
  const pairCounts = {
    total: pairs.length,
    positive: pairs.filter((p) => p.gold === 'positive').length,
    negative: pairs.filter((p) => p.gold === 'negative').length,
    mixed: pairs.filter((p) => p.gold === 'mixed').length,
    ignored: pairs.filter((p) => p.gold === 'ignored').length,
  };
  const byGoldClass = Object.fromEntries(LABELS.map((l) => [l, 0]));
  for (const set of labelsByPair.values())
    for (const l of LABELS) if (set.has(l)) byGoldClass[l]++;

  const evaluated = pairs.filter((p) => p.gold === 'positive' || p.gold === 'negative');
  const yTrue = evaluated.map((p) => p.gold === 'positive');
  const scores = evaluated.map((p) => p.index);
  const probabilities = scores.map((s) => s / 100);
  const evidencePred = evaluated.map((p) => EVIDENCE_STATUSES.has(p.status));
  return {
    threshold,
    pairCounts,
    byGoldClass,
    score: confusionAtThreshold(yTrue, scores, threshold),
    evidence: confusion(yTrue, evidencePred),
    auc: rocAuc(yTrue, scores),
    brier: brier(yTrue, probabilities),
    calibration: calibration(yTrue, probabilities),
    perDevice: perDevice(
      evaluated.map((p) => ({ device: p.device, gold: p.gold === 'positive', predicted: p.index >= threshold })),
    ),
  };
}

// Parse one labelled-flow file's text (JSONL or CSV) and evaluate it.
export function evaluateText(text, options = {}) {
  const { flows, stats } = parse([text]);
  return {
    flows,
    stats,
    report: evaluateFlows(flows, options),
  };
}

const fmt = (value, digits = 3) => (value === null ? 'n/a' : Number(value).toFixed(digits));
const pct = (value) => (value === null ? 'n/a' : (value * 100).toFixed(1) + '%');

export function formatReport(report) {
  const lines = [];
  lines.push('Egress Lens labelled-flow evaluation');
  lines.push('file: ' + report.file);
  lines.push('threshold: ' + report.threshold + ' (telemetry index 0-100)');
  const p = report.parse;
  lines.push(`parse: read ${p.read}, invalid ${p.invalid}, excluded ${p.excluded}, unmatched ${p.unmatched}`);
  const c = report.pairCounts;
  lines.push(`pairs: total ${c.total} (positive ${c.positive}, negative ${c.negative}, mixed ${c.mixed}, ignored ${c.ignored})`);
  const g = report.byGoldClass;
  lines.push(
    'gold classes (pairs touching label): ' +
      LABELS.map((l) => `${l} ${g[l]}`).join(', '),
  );
  lines.push('');
  const s = report.score;
  lines.push(`telemetry score >= ${report.threshold}`);
  lines.push(`  TP ${s.tp}  FP ${s.fp}  TN ${s.tn}  FN ${s.fn}`);
  lines.push(
    `  precision ${fmt(s.precision)}  recall ${fmt(s.recall)}  F1 ${fmt(s.f1)}  FPR ${fmt(s.fpr)}  accuracy ${fmt(s.accuracy)}`,
  );
  const e = report.evidence;
  lines.push('evidence rules (status Labelled data / Sensitive field / Telemetry)');
  lines.push(`  TP ${e.tp}  FP ${e.fp}  TN ${e.tn}  FN ${e.fn}`);
  lines.push(
    `  precision ${fmt(e.precision)}  recall ${fmt(e.recall)}  F1 ${fmt(e.f1)}  FPR ${fmt(e.fpr)}  accuracy ${fmt(e.accuracy)}`,
  );
  lines.push('');
  lines.push(`ROC-AUC ${fmt(report.auc)}  Brier ${fmt(report.brier)}`);
  lines.push('');
  lines.push('calibration (10 bins, score = index / 100)');
  lines.push('  bin          count  mean score  positive rate');
  for (const row of report.calibration)
    lines.push(
      `  ${row.lo.toFixed(1)}-${row.hi.toFixed(1)}   ${String(row.count).padStart(5)}  ${fmt(row.meanScore).padStart(10)}  ${pct(row.positiveRate).padStart(13)}`,
    );
  lines.push('');
  lines.push('per-device FPR (devices with at least one clean pair)');
  lines.push('  device                      pairs  clean  concerning  FP  FPR');
  for (const d of report.perDevice)
    lines.push(
      `  ${d.device.padEnd(26)}  ${String(d.pairs).padStart(5)}  ${String(d.clean).padStart(5)}  ${String(d.concerning).padStart(10)}  ${String(d.falsePositives).padStart(2)}  ${fmt(d.fpr)}`,
    );
  if (!report.perDevice.length) lines.push('  (none)');
  return lines.join('\n') + '\n';
}

function option(args, name) {
  const prefix = '--' + name + '=';
  const hit = args.find((s) => s.startsWith(prefix));
  return hit === undefined ? undefined : hit.slice(prefix.length);
}

const USAGE = 'Usage: node eval/evaluate.js --data=<file> [--threshold=60] [--json]';

function fail(message, code = 2) {
  process.stderr.write(message + '\n');
  process.exitCode = code;
}

export function main(argv = process.argv) {
  const args = argv.slice(2);
  const allowed = new Set(['--json']);
  for (const a of args) {
    if (allowed.has(a)) continue;
    if (a.startsWith('--data=') || a.startsWith('--threshold=')) continue;
    return fail('Unknown argument: ' + a + '\n' + USAGE);
  }
  const file = option(args, 'data');
  if (!file) return fail('Missing --data=<file>\n' + USAGE);
  const rawThreshold = option(args, 'threshold');
  let threshold = 60;
  if (rawThreshold !== undefined) {
    threshold = Number(rawThreshold);
    if (rawThreshold.trim() === '' || !Number.isFinite(threshold) || threshold < 0 || threshold > 100)
      return fail('Invalid --threshold: expected a number between 0 and 100');
  }
  let text;
  try {
    text = readFileSync(file, 'utf8');
  } catch (error) {
    return fail('Cannot read data file "' + file + '": ' + (error?.code ?? error?.message ?? error));
  }
  let parsed;
  try {
    parsed = evaluateText(text, { threshold });
  } catch (error) {
    return fail('Cannot parse data file "' + file + '": ' + (error?.message ?? error));
  }
  if (!parsed.flows.length) {
    return fail('No labelled flows could be parsed from "' + file + '"' + emptyHint(parsed.stats));
  }
  const r = parsed.report;
  const report = {
    file,
    threshold: r.threshold,
    parse: {
      read: parsed.stats.read,
      invalid: parsed.stats.invalid,
      excluded: parsed.stats.excluded,
      unmatched: parsed.stats.unmatched,
    },
    pairCounts: r.pairCounts,
    byGoldClass: r.byGoldClass,
    score: r.score,
    evidence: r.evidence,
    auc: r.auc,
    brier: r.brier,
    calibration: r.calibration,
    perDevice: r.perDevice,
  };
  if (args.includes('--json')) process.stdout.write(JSON.stringify(report) + '\n');
  else process.stdout.write(formatReport(report));
}

function emptyHint(stats) {
  const bits = [];
  if (stats.read === 0) bits.push('file is empty or has no data rows');
  else bits.push(`read ${stats.read} row(s): invalid ${stats.invalid}, excluded ${stats.excluded}`);
  return ' (' + bits.join('; ') + ')';
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    main();
  } catch (error) {
    fail('Evaluation failed: ' + (error?.message ?? error));
  }
}
