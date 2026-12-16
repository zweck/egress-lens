// Pure feature extraction over parsed flow records. Shared by browser and Node:
// no node: imports, no input mutation, deterministic output order.

// The five inputs of the logistic model in model.js, in model-vector order.
export const MODEL_FEATURES = ['telemetryTerm', 'regular', 'repeated', 'smallUploads', 'serviceTerm'];

// Fixed numeric order for feature vectors. New names, if any, go at the end.
export const FEATURE_NAMES = [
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
];

const TELEMETRY_TERM =
  /(^|[.-])(metrics|insights|events|beacon|analytics|telemetry|tracking|diagnostics|crashlytics|stats|collect|pixel)([.-]|$)/;
const SERVICE_TERM = /(^|[.-])(ntp|time|dns|update|updates|cdn|ocsp|backup)([.-]|$)/;
const IPV4 = /^\d+\.\d+\.\d+\.\d+$/;

function median(values) {
  if (!values.length) return null;
  const v = values.slice().sort((a, b) => a - b);
  return (v[Math.floor(v.length / 2)] + v[Math.floor((v.length - 1) / 2)]) / 2;
}

// Same rule the model uses for "No hostname available. Ownership unknown."
function ipLiteralOf(host) {
  return !host.includes('.') || IPV4.test(host);
}

// Group flows into (device, host) pairs and derive per-pair features.
// Pair order follows first appearance in `flows`.
export function pairFeatures(flows, { trust = [] } = {}) {
  const devices = new Map(),
    groups = new Map();
  for (const row of flows) {
    if (!devices.has(row.host)) devices.set(row.host, new Set());
    devices.get(row.host).add(row.device);
    const key = JSON.stringify([row.device, row.host]);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(row);
  }
  const rules = Array.isArray(trust) ? trust.filter((rule) => rule && typeof rule === 'object') : [];
  return Array.from(groups.values(), (input) => {
    const rows = input.slice().sort((a, b) => a.ts - b.ts);
    const device = rows[0].device,
      host = rows[0].host;
    const first = rows[0].ts,
      last = rows[rows.length - 1].ts,
      count = rows.length;
    const values = rows.map((r) => r.bytes).filter((v) => v != null);
    const totalBytes = values.reduce((a, b) => a + b, 0);
    const bytes = values.length ? totalBytes : null;
    const missing = count - values.length;
    const med = median(values);
    const medianBytes = med ?? 0;
    const maxBytes = values.reduce((m, v) => (v > m ? v : m), 0);
    const bytesKnownFraction = values.length / count;

    const gaps = rows.slice(1).map((r, i) => (r.ts - rows[i].ts) / 1000);
    const interval = median(gaps);
    const intervalSeconds = interval ?? 0;
    const regularity = gaps.length
      ? gaps.filter((v) => Math.abs(v - interval) <= interval * 0.15).length / gaps.length
      : 0;

    const regular = gaps.length >= 3 && interval >= 3 && regularity >= 0.8;
    const small = values.length >= count * 0.8 && med !== null && med <= 8192;
    const telemetryTerm = TELEMETRY_TERM.test(host) ? 1 : 0;
    const serviceTerm = SERVICE_TERM.test(host) ? 1 : 0;
    const known =
      rules.some((rule) => rule.host === host && (rule.device === '*' || rule.device === device)) ? 1 : 0;
    const rare = devices.get(host).size === 1 ? 1 : 0;

    const hints = [...new Set(rows.flatMap((r) => (Array.isArray(r.hints) ? r.hints : [])))];
    const tags = [...new Set(rows.map((r) => r.tag).filter((t) => typeof t === 'string' && t))];
    // "sensitive hint" = upstream sensitive-category tag or URL parameter hint.
    const hasSensitiveHint = hints.length || tags.length ? 1 : 0;
    const labelledSensitive = rows.some((r) => r.label === 'sensitive') ? 1 : 0;
    const ipLiteral = ipLiteralOf(host) ? 1 : 0;
    const hasJa3 = rows.some((r) => typeof r.ja3 === 'string' && r.ja3.length > 0) ? 1 : 0;
    const spanSeconds = (last - first) / 1000;

    const stats = {
      gaps: gaps.length,
      intervalSeconds,
      regularity,
      medianBytes,
      maxBytes,
      totalBytes,
      knownBytes: values.length,
      bytesKnownFraction,
      spanSeconds,
      tags,
    };
    const features = {
      telemetryTerm,
      serviceTerm,
      regular: regular ? 1 : 0,
      repeated: count >= 4 ? 1 : 0,
      smallUploads: small ? 1 : 0,
      hasSensitiveHint,
      labelledSensitive,
      known,
      rare,
      ipLiteral,
      hasJa3,
      flowCount: count,
      totalBytes,
      medianBytes,
      maxBytes,
      bytesKnownFraction,
      intervalSeconds,
      regularity,
      spanSeconds,
    };
    return {
      device,
      host,
      first,
      last,
      count,
      bytes,
      missing,
      known: known === 1,
      rare: rare === 1,
      hints,
      tag: tags.join(', '),
      stats,
      features,
    };
  });
}

export function featureVector(pair) {
  return FEATURE_NAMES.map((name) => Number(pair.features[name]));
}

export function modelVector(pair) {
  return [1, ...MODEL_FEATURES.map((name) => Number(pair.features[name]))];
}
