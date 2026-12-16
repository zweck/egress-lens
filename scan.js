import { statSync, readFileSync, accessSync, constants } from 'node:fs';
import { parse } from './web/parse.js';
import { classify, parseTrust } from './web/model.js';
import { demo, demoTrust } from './eval/demo.js';
import { FeedbackStore } from './live/feedback.js';

const args = process.argv.slice(2);
const option = (name) => args.find((s) => s.startsWith('--' + name + '='))?.slice(name.length + 3);
const files = args.filter((s) => !s.startsWith('--'));
const sample = args.includes('--demo');
const exportLabels = args.includes('--export-labels');
const feedbackPath = option('feedback');
if (args.includes('--help')) {
  console.error(
    'Usage: node scan.js export.csv [conn.log ssl.log ...] [--trust=expected.txt] [--watch=30] [--json]\n' +
      '       node scan.js --feedback=private/feedback.jsonl [--export-labels]\n' +
      '       node scan.js --demo',
  );
  process.exit(0);
}
if (exportLabels) {
  if (sample) {
    console.error('--export-labels cannot be combined with --demo.');
    process.exit(1);
  }
  if (option('watch') !== undefined) {
    console.error('--export-labels cannot be combined with --watch.');
    process.exit(1);
  }
  if (args.includes('--json')) {
    console.error('--export-labels cannot be combined with --json.');
    process.exit(1);
  }
  if (!feedbackPath) {
    console.error('--export-labels requires --feedback=<path>.');
    process.exit(1);
  }
  if (!files.length) {
    console.error('--export-labels requires flow files.');
    process.exit(1);
  }
}
if ((!sample && !files.length) || (sample && files.length)) {
  console.error(
    'Usage: node scan.js export.csv [conn.log ssl.log ...] [--trust=expected.txt] [--watch=30] [--json]\n' +
      '       node scan.js --feedback=private/feedback.jsonl [--export-labels]\n' +
      '       node scan.js --demo',
  );
  process.exit(1);
}
const delay = Number(option('watch') ?? 0);
if (option('watch') !== undefined && (!Number.isInteger(delay) || delay < 5 || delay > 86400))
  throw Error('Use 5–86400 seconds for --watch');

async function loadFeedback() {
  if (feedbackPath === undefined) return null;
  try {
    if (!feedbackPath) throw Error('empty path');
    const info = statSync(feedbackPath);
    if (!info.isFile()) throw Error('not a file');
    accessSync(feedbackPath, constants.R_OK);
    return await new FeedbackStore(feedbackPath).load();
  } catch (e) {
    console.error('Cannot read feedback file: ' + (e.message || e));
    return undefined;
  }
}

function mergeTrust(base, extra) {
  const seen = new Set(),
    rules = [];
  for (const rule of [...base, ...extra]) {
    const key = JSON.stringify([rule.device, rule.host]);
    if (seen.has(key)) continue;
    seen.add(key);
    rules.push(rule);
  }
  return rules;
}

async function run() {
  const store = await loadFeedback();
  if (store === undefined) return false;
  if (files.reduce((n, f) => n + statSync(f).size, 0) > 32 * 1024 * 1024)
    throw Error('Limit exports to 32 MiB combined.');
  if (exportLabels) {
    const { flows } = parse(files.map((f) => readFileSync(f, 'utf8')));
    const decisions = new Map(
      store.decisions().map((row) => [JSON.stringify([row.device, row.host]), row.action]),
    );
    for (const flow of flows) {
      const action = decisions.get(JSON.stringify([flow.device, flow.host]));
      if (!action) continue;
      console.log(
        JSON.stringify({
          timestamp: new Date(flow.ts).toISOString(),
          device: flow.device,
          destination: flow.host,
          bytes_out: flow.bytes ?? null,
          sensitive_category: flow.tag || '',
          label: action === 'allow' ? 'expected' : 'suspect',
        }),
      );
    }
    return true;
  }
  const base = parseTrust(
    option('trust') ? readFileSync(option('trust'), 'utf8') : sample ? demoTrust : '',
  );
  const trust = store ? mergeTrust(base, store.expectedRules()) : base;
  const { flows, stats } = parse(sample ? [demo()] : files.map((f) => readFileSync(f, 'utf8')));
  const results = classify(flows, trust);
  if (args.includes('--json')) console.log(JSON.stringify({ sample, stats, results }));
  else {
    console.log(sample ? 'Synthetic demo' : 'Outbound traffic', new Date().toISOString(), stats);
    console.table(
      results.map(({ device, host, status, count, bytes, index }) => ({
        device,
        host,
        status,
        count,
        bytes,
        telemetry: index,
      })),
    );
  }
  if (!flows.length && !delay) process.exitCode = 2;
  return true;
}
const ok = await run();
if (!ok) process.exitCode = 1;
if (delay && ok) setInterval(run, delay * 1000);
