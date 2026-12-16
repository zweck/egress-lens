import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, stat, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { FeedbackStore, validateDecision, ACTIONS } from '../live/feedback.js';

const scan = fileURLToPath(new URL('../scan.js', import.meta.url));
const runScan = (args) => spawnSync(process.execPath, [scan, ...args], { encoding: 'utf8' });
const jsonl = (rows) => rows.map((row) => JSON.stringify(row)).join('\n') + '\n';

test('validateDecision accepts and normalises valid decisions', () => {
  assert.deepEqual(validateDecision({ device: ' TV ', host: 'Metrics.Example.', action: 'ALLOW' }), {
    device: 'TV',
    host: 'metrics.example',
    action: 'allow',
  });
  assert.deepEqual(validateDecision({ device: 'Office laptop', host: 'cdn.example', action: ' flag' }), {
    device: 'Office laptop',
    host: 'cdn.example',
    action: 'flag',
  });
  assert.deepEqual(ACTIONS, ['allow', 'flag', 'block']);
});

test('validateDecision rejects malformed hosts, devices and actions', () => {
  for (const value of [
    null,
    'allow',
    [],
    { device: '', host: 'metrics.example', action: 'allow' },
    { device: '   ', host: 'metrics.example', action: 'allow' },
    { device: 'x'.repeat(121), host: 'metrics.example', action: 'allow' },
    { device: 'bad\u202eTV', host: 'metrics.example', action: 'allow' },
    { device: 'bad\u0001TV', host: 'metrics.example', action: 'allow' },
    { device: 'TV', host: '', action: 'allow' },
    { device: 'TV', host: '*.example', action: 'allow' },
    { device: 'TV', host: '192.168.1.4', action: 'allow' },
    { device: 'TV', host: 'printer.local', action: 'allow' },
    { device: 'TV', host: 'localhost', action: 'allow' },
    { device: 'TV', host: 'metrics.example', action: 'trust' },
    { device: 'TV', host: 'metrics.example' },
  ]) {
    assert.throws(() => validateDecision(value), Error, JSON.stringify(value));
  }
});

test('store appends JSON lines with 0600 file and 0700 directory, then reloads', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'egress-feedback-'));
  try {
    const path = join(folder, 'nested', 'feedback.jsonl');
    const store = new FeedbackStore(path);
    await store.load();
    assert.equal(store.corrupt, 0);
    assert.deepEqual(store.decisions(), []);
    const stored = await store.add({ device: 'TV', host: 'Metrics.Example', action: 'allow' });
    assert.equal(stored.device, 'TV');
    assert.equal(stored.host, 'metrics.example');
    assert.equal(stored.action, 'allow');
    assert.ok(stored.at > 0);
    const text = await readFile(path, 'utf8');
    assert.equal(text.trim().split('\n').length, 1);
    const line = JSON.parse(text.trim());
    assert.deepEqual(Object.keys(line), ['v', 'at', 'device', 'host', 'action']);
    assert.equal(line.v, 1);
    assert.equal(line.at, stored.at);
    // Node exposes only the read-only bit of Windows file permissions.
    if (process.platform !== 'win32') {
      assert.equal((await stat(path)).mode & 0o777, 0o600);
      assert.equal((await stat(join(folder, 'nested'))).mode & 0o777, 0o700);
    }

    const reloaded = await new FeedbackStore(path).load();
    assert.deepEqual(reloaded.decisions(), [stored]);
    assert.deepEqual(reloaded.summary(), { allow: 1, flag: 0, block: 0 });
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});

test('concurrent adds are serialised and keep every line', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'egress-feedback-'));
  try {
    const path = join(folder, 'feedback.jsonl');
    const store = new FeedbackStore(path);
    await store.load();
    const adds = await Promise.all(
      Array.from({ length: 12 }, (_, i) =>
        store.add({ device: 'TV', host: 'host' + i + '.example', action: i % 2 ? 'flag' : 'allow' }),
      ),
    );
    const lines = (await readFile(path, 'utf8')).trim().split('\n');
    assert.equal(lines.length, 12);
    assert.equal(new Set(lines.map((line) => JSON.parse(line).host)).size, 12);
    assert.equal(store.decisions().length, 12);
    assert.equal(adds.length, 12);
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});

test('latest decision per pair wins, dedupes, and expectedRules only includes allow', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'egress-feedback-'));
  try {
    const path = join(folder, 'feedback.jsonl');
    const lines = [
      { v: 1, at: 1, device: 'TV', host: 'metrics.example', action: 'flag' },
      { v: 1, at: 2, device: 'TV', host: 'metrics.example', action: 'allow' },
      { v: 1, at: 3, device: 'TV', host: 'tracker.example', action: 'block' },
      { v: 1, at: 4, device: 'Laptop', host: 'backup.example', action: 'allow' },
      { v: 1, at: 5, device: 'Laptop', host: 'backup.example', action: 'flag' },
    ];
    await writeFile(path, lines.map((row) => JSON.stringify(row)).join('\n') + '\n');
    const store = await new FeedbackStore(path).load();
    assert.equal(store.corrupt, 0);
    assert.deepEqual(store.decisions(), [
      { device: 'Laptop', host: 'backup.example', action: 'flag', at: 5 },
      { device: 'TV', host: 'metrics.example', action: 'allow', at: 2 },
      { device: 'TV', host: 'tracker.example', action: 'block', at: 3 },
    ]);
    assert.deepEqual(store.expectedRules(), [{ device: 'TV', host: 'metrics.example' }]);
    assert.deepEqual(store.summary(), { allow: 1, flag: 1, block: 1 });
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});

test('corrupt lines are skipped and counted without crashing load', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'egress-feedback-'));
  try {
    const path = join(folder, 'feedback.jsonl');
    await writeFile(
      path,
      [
        'not json',
        JSON.stringify({ v: 1, at: 10, device: 'TV', host: 'metrics.example', action: 'allow' }),
        JSON.stringify({ v: 2, at: 11, device: 'TV', host: 'other.example', action: 'allow' }),
        JSON.stringify({ v: 1, at: 'x', device: 'TV', host: 'other.example', action: 'allow' }),
        JSON.stringify({ v: 1, at: 12, device: 'TV', host: 'not a host', action: 'flag' }),
        '{"v":1,"at":13,"device":"TV","host":"blocked.example","action":"allow"}',
        '""',
        JSON.stringify({ v: 1, at: 14, device: 'TV', host: 'final.example', action: 'block' }),
      ].join('\n') + '\n',
    );
    const store = await new FeedbackStore(path).load();
    assert.equal(store.corrupt, 5);
    assert.deepEqual(
      store.decisions().map((row) => [row.host, row.action]),
      [
        ['blocked.example', 'allow'],
        ['final.example', 'block'],
        ['metrics.example', 'allow'],
      ],
    );
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});

test('CLI --export-labels prints labelled-flow JSONL for decided pairs only', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'egress-feedback-'));
  try {
    const feedback = join(folder, 'feedback.jsonl');
    await writeFile(
      feedback,
      jsonl([
        { v: 1, at: 1, device: 'TV', host: 'metrics.example', action: 'allow' },
        { v: 1, at: 2, device: 'TV', host: 'tracker.example', action: 'flag' },
        { v: 1, at: 3, device: 'Laptop', host: 'backup.example', action: 'block' },
      ]),
    );
    const flows = join(folder, 'flows.jsonl');
    await writeFile(
      flows,
      jsonl([
        {
          timestamp: '2026-12-15T08:00:00Z',
          device: 'TV',
          destination: 'metrics.example',
          bytes_out: 1760,
          sensitive_category: 'location',
        },
        { timestamp: '2026-12-15T08:05:00Z', device: 'TV', destination: 'tracker.example', bytes_out: null },
        { timestamp: '2026-12-15T08:06:00Z', device: 'Laptop', destination: 'backup.example', bytes_out: 512 },
        { timestamp: '2026-12-15T08:07:00Z', device: 'TV', destination: 'other.example', bytes_out: 10 },
      ]),
    );
    const out = runScan([flows, '--feedback=' + feedback, '--export-labels']);
    assert.equal(out.status, 0, out.stderr);
    assert.equal(out.stderr, '');
    assert.deepEqual(
      out.stdout.trim().split('\n').map((line) => JSON.parse(line)),
      [
        {
          timestamp: '2026-12-15T08:00:00.000Z',
          device: 'TV',
          destination: 'metrics.example',
          bytes_out: 1760,
          sensitive_category: 'location',
          label: 'expected',
        },
        {
          timestamp: '2026-12-15T08:05:00.000Z',
          device: 'TV',
          destination: 'tracker.example',
          bytes_out: null,
          sensitive_category: '',
          label: 'suspect',
        },
        {
          timestamp: '2026-12-15T08:06:00.000Z',
          device: 'Laptop',
          destination: 'backup.example',
          bytes_out: 512,
          sensitive_category: '',
          label: 'suspect',
        },
      ],
    );
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});

test('CLI --feedback adds allow-only rules to trust in a normal scan', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'egress-feedback-'));
  try {
    const feedback = join(folder, 'feedback.jsonl');
    await writeFile(
      feedback,
      jsonl([
        { v: 1, at: 1, device: 'TV', host: 'cdn.example', action: 'allow' },
        { v: 1, at: 2, device: 'TV', host: 'tracker.example', action: 'flag' },
        { v: 1, at: 3, device: 'Laptop', host: 'backup.example', action: 'block' },
      ]),
    );
    const flows = join(folder, 'flows.jsonl');
    await writeFile(
      flows,
      jsonl([
        { timestamp: '2026-12-15T08:00:00Z', device: 'TV', destination: 'cdn.example', bytes_out: 400 },
        { timestamp: '2026-12-15T08:00:00Z', device: 'TV', destination: 'tracker.example', bytes_out: 400 },
        { timestamp: '2026-12-15T08:00:00Z', device: 'Laptop', destination: 'backup.example', bytes_out: 400 },
      ]),
    );
    const out = runScan([flows, '--feedback=' + feedback, '--json']);
    assert.equal(out.status, 0, out.stderr);
    const data = JSON.parse(out.stdout);
    const by = new Map(data.results.map((row) => [row.device + '|' + row.host, row]));
    assert.equal(by.get('TV|cdn.example').known, true);
    assert.equal(by.get('TV|cdn.example').status, 'Expected');
    assert.equal(by.get('TV|tracker.example').known, false);
    assert.equal(by.get('Laptop|backup.example').known, false);
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});

test('CLI rejects unreadable feedback paths and unsupported export-label combinations', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'egress-feedback-'));
  try {
    const feedback = join(folder, 'feedback.jsonl');
    await writeFile(feedback, jsonl([{ v: 1, at: 1, device: 'TV', host: 'cdn.example', action: 'allow' }]));
    const flows = join(folder, 'flows.jsonl');
    await writeFile(
      flows,
      jsonl([{ timestamp: '2026-12-15T08:00:00Z', device: 'TV', destination: 'cdn.example', bytes_out: 400 }]),
    );

    const missing = runScan([flows, '--feedback=' + join(folder, 'missing.jsonl'), '--json']);
    assert.equal(missing.status, 1);
    assert.equal(missing.stdout, '');
    assert.match(missing.stderr, /feedback/i);
    assert.doesNotMatch(missing.stderr, /^\s+at /m);

    const isDir = runScan([flows, '--feedback=' + folder, '--json']);
    assert.equal(isDir.status, 1);
    assert.match(isDir.stderr, /feedback/i);

    const demo = runScan(['--export-labels', '--demo']);
    assert.equal(demo.status, 1);
    assert.match(demo.stderr, /--demo/);

    const watch = runScan([flows, '--feedback=' + feedback, '--export-labels', '--watch=30']);
    assert.equal(watch.status, 1);
    assert.match(watch.stderr, /--watch/);

    const noFeedback = runScan([flows, '--export-labels']);
    assert.equal(noFeedback.status, 1);
    assert.match(noFeedback.stderr, /--feedback/);

    const noFiles = runScan(['--export-labels', '--feedback=' + feedback]);
    assert.equal(noFiles.status, 1);
    assert.match(noFiles.stderr, /flow files/);
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
});
