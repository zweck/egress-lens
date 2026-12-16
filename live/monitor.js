import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { classify, parseTrust } from '../web/model.js';
import { validateEntries } from '../web/reputation.js';
import { readSockets, readNeighbours, notify, LocalTraffic } from './platform.js';
import { Gateway, LogFeed } from './feed.js';
import { Sharing } from './sharing.js';
import { FeedbackStore } from './feedback.js';

export class Alerts {
  history = [];
  latest = new Map();
  check(results, now) {
    const fresh = [];
    for (const [key, seen] of this.latest) if (now - seen > 1800000) this.latest.delete(key);
    for (const r of results) {
      const signal =
        r.priority >= 4
          ? r.status
          : r.known
            ? null
            : r.index >= 60
              ? 'Likely telemetry'
              : r.bytes == null && r.regular && r.count >= 6
                ? 'Recurring connections · size unknown'
                : r.bytes >= 5242880
                  ? 'Unrecognised transfer ≥ 5 MiB'
                  : null;
      if (!signal) continue;
      const key = JSON.stringify([r.device, r.host, signal]);
      const before = this.latest.get(key);
      this.latest.set(key, now);
      if (before != null && now - before < 900000) continue;
      fresh.push({ device: r.device, host: r.host, signal, time: now });
    }
    this.history = [...fresh, ...this.history].filter((a) => now - a.time < 3600000).slice(0, 100);
    return fresh.length;
  }
}

export async function configuration() {
  try {
    const config = JSON.parse(await readFile(new URL('../private/live.json', import.meta.url), 'utf8'));
    if (!config || typeof config !== 'object' || (config.logs && config.netflow))
      throw Error('Choose one gateway source');
    if (
      config.logs &&
      (!Array.isArray(config.logs) ||
        !config.logs.length ||
        !config.logs.every((p) => typeof p === 'string'))
    )
      throw Error('Invalid log paths');
    if (config.gatewayOnly && !config.logs && !config.netflow)
      throw Error('A source is required for gatewayOnly');
    return config;
  } catch (e) {
    if (e.code === 'ENOENT') return {};
    throw e;
  }
}

async function reputationOverlay() {
  try {
    const parsed = JSON.parse(
      await readFile(fileURLToPath(new URL('../private/reputation.json', import.meta.url)), 'utf8'),
    );
    return validateEntries(parsed, 1000);
  } catch {
    return [];
  }
}

export async function startMonitor(allowSharing = false) {
  const config = await configuration();
  const expected = parseTrust((config.expected ?? []).join('\n'));
  const feedback = new FeedbackStore(
    fileURLToPath(new URL('../private/feedback.jsonl', import.meta.url)),
  );
  await feedback.load();
  const reputation = await reputationOverlay();
  const mergedExpected = () => {
    const seen = new Set(),
      rules = [];
    for (const rule of [...expected, ...feedback.expectedRules()]) {
      const key = JSON.stringify([rule.device, rule.host]);
      if (seen.has(key)) continue;
      seen.add(key);
      rules.push(rule);
    }
    return rules;
  };
  const sharing = allowSharing && process.platform === 'linux' && !config.logs && !config.netflow
    ? new Sharing() : null;
  const gateway = sharing ?? (config.logs ? new LogFeed(config.logs) : new Gateway());
  if (config.netflow) gateway.start(config.netflow);
  const local = new LocalTraffic(),
    alerts = new Alerts();
  let neighbours = [],
    nextDiscovery = 0,
    state,
    discovery = 'Waiting',
    lastNotify = 0,
    pending = 0,
    notice = 'Enabled';
  async function discover() {
    try {
      neighbours = await readNeighbours();
      discovery = 'IPv4 neighbour cache';
    } catch {
      neighbours = [];
      discovery = 'Discovery unavailable';
    }
  }
  async function tick() {
    const start = Date.now();
    if (start >= nextDiscovery) {
      nextDiscovery = start + 30000;
      void discover();
    }
    const [sockets, remote] = await Promise.all([
      config.gatewayOnly ? null : readSockets().catch(() => null),
      gateway.snapshot(start),
    ]);
    const now = Date.now();
    if (sockets) local.sample(sockets, now);
    else local.previous = undefined;
    const all = [...remote.flows, ...(config.gatewayOnly ? [] : local.flows(now - 900000))];
    const truncated = all.length > 25000;
    const flows = truncated ? all.sort((a, b) => b.ts - a.ts).slice(0, 25000) : all;
    const trust = mergedExpected();
    const results = classify(flows, trust);
    pending += alerts.check(results, now);
    if (pending && now - lastNotify >= 30000) {
      lastNotify = now;
      const count = pending;
      pending = 0;
      notify(count)
        .then(() => {
          notice = 'Enabled';
        })
        .catch(() => {
          notice = 'Delivery failed · check desktop notifications';
        });
    }
    const sources = new Set(remote.flows.map((f) => f.device));
    state = {
      at: now,
      platform: process.platform,
      local: config.gatewayOnly
        ? 'Gateway only'
        : sockets
          ? process.platform === 'linux'
            ? 'This PC · TCP sent bytes'
            : 'This computer · TCP connections only'
          : 'Local TCP unavailable',
      localOk: config.gatewayOnly ? !!remote.last && now - remote.last < 120000 : !!sockets,
      discovery,
      neighbours,
      notification: notice,
      gateway: remote.status,
      gatewayAt: remote.last,
      covered: [...sources],
      expected: trust,
      feedback: { decisions: feedback.decisions() },
      reputation,
      truncated,
      alerts: alerts.history,
      flows,
    };
    setTimeout(tick, Math.max(200, 2000 - (Date.now() - start)));
  }
  await tick();
  return {
    sharing,
    getState: () => state,
    recordFeedback: async (decision) => feedback.add(decision),
  };
}
