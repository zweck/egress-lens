// Append-only local feedback store. Node-only: lives beside the monitor.
import { appendFile, chmod, mkdir, readFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { hostName, internal } from '../web/parse.js';

export const ACTIONS = ['allow', 'flag', 'block'];
const control = /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/;

export function validateDecision(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw Error('Decision must be an object');
  const device = String(value.device ?? '').trim();
  if (!device) throw Error('Device is required');
  if (device.length > 120) throw Error('Device must be 120 characters or fewer');
  if (control.test(device)) throw Error('Device contains invalid characters');
  const host = hostName(value.host);
  if (!host) throw Error('Enter a valid hostname');
  if (internal(host)) throw Error('Host must be a public hostname');
  const action = String(value.action ?? '')
    .trim()
    .toLowerCase();
  if (!ACTIONS.includes(action)) throw Error('Action must be allow, flag or block');
  return { device, host, action };
}

function compare(a, b) {
  for (const key of ['device', 'host'])
    if (a[key] !== b[key]) return a[key] < b[key] ? -1 : 1;
  return 0;
}

export class FeedbackStore {
  constructor(path) {
    this.path = path;
    this.corrupt = 0;
    this.rows = new Map();
    this.queue = Promise.resolve();
  }

  // Read the file from disk. Missing files are empty stores; corrupt lines are counted.
  async load() {
    this.corrupt = 0;
    this.rows = new Map();
    let text;
    try {
      text = await readFile(this.path, 'utf8');
    } catch (e) {
      if (e.code === 'ENOENT') return this;
      throw e;
    }
    for (const line of text.split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        const row = JSON.parse(line);
        if (
          !row ||
          typeof row !== 'object' ||
          Array.isArray(row) ||
          row.v !== 1 ||
          !Number.isFinite(row.at) ||
          row.at < 0
        )
          throw Error();
        const decision = validateDecision(row);
        this.rows.set(JSON.stringify([decision.device, decision.host]), {
          ...decision,
          at: row.at,
        });
      } catch {
        this.corrupt++;
      }
    }
    return this;
  }

  // Latest decision per (device, host), sorted deterministically by device then host.
  decisions() {
    return [...this.rows.values()].map((row) => ({ ...row })).sort(compare);
  }

  expectedRules() {
    return this.decisions()
      .filter((row) => row.action === 'allow')
      .map(({ device, host }) => ({ device, host }));
  }

  summary() {
    const counts = { allow: 0, flag: 0, block: 0 };
    for (const row of this.rows.values()) counts[row.action]++;
    return counts;
  }

  add(value) {
    const decision = validateDecision(value);
    const job = this.queue.then(async () => {
      const at = Date.now();
      const row = { v: 1, at, ...decision };
      const folder = dirname(this.path);
      await mkdir(folder, { recursive: true, mode: 0o700 });
      try {
        await chmod(folder, 0o700);
      } catch {}
      await appendFile(this.path, JSON.stringify(row) + '\n', {
        encoding: 'utf8',
        mode: 0o600,
        flag: 'a',
      });
      await chmod(this.path, 0o600);
      this.rows.set(JSON.stringify([decision.device, decision.host]), { ...decision, at });
      return { ...decision, at };
    });
    this.queue = job.catch(() => {});
    return job;
  }
}
