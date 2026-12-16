import { hostName, internal } from './parse.js';
import { pairFeatures, modelVector } from './features.js';

// Small, auditable logistic model. Rows represent synthetic traffic profiles.
// Columns: telemetry label, periodic, repeated, small uploads, service label, class.
// The output is a ranking signal, not a calibrated probability.
const training = [
  [1, 1, 1, 1, 0, 1],
  [1, 0, 1, 1, 0, 1],
  [1, 0, 1, 0, 0, 1],
  [1, 0, 0, 1, 0, 1],
  [0, 1, 1, 1, 0, 1],
  [0, 1, 1, 1, 0, 1],
  [1, 1, 1, 0, 0, 1],
  [1, 0, 0, 0, 0, 0],
  [0, 1, 1, 1, 1, 0],
  [0, 1, 1, 0, 1, 0],
  [0, 0, 1, 1, 0, 0],
  [0, 0, 0, 1, 0, 0],
  [0, 0, 0, 0, 0, 0],
  [0, 1, 1, 0, 0, 0],
  [0, 0, 1, 0, 0, 0],
  [0, 0, 1, 1, 1, 0],
  [1, 1, 1, 1, 1, 1],
  [0, 0, 0, 0, 1, 0],
  [0, 0, 0, 1, 1, 0],
  [0, 0, 1, 0, 1, 0],
];
const sigmoid = (z) => 1 / (1 + Math.exp(-z));
function predict(w, x) {
  return sigmoid(w.reduce((sum, v, i) => sum + v * x[i], 0));
}
function fit() {
  const w = Array(6).fill(0);
  for (let epoch = 0; epoch < 600; epoch++) {
    const gradient = w.map((v, i) => (i === 0 ? 0 : 0.12 * v));
    for (const row of training) {
      const x = [1, ...row.slice(0, -1)];
      const residual = predict(w, x) - row.at(-1);
      x.forEach((xi, i) => (gradient[i] += xi * residual));
    }
    w.forEach((v, i) => (w[i] = v - 0.09 * gradient[i]));
  }
  return w;
}
const weights = fit();

export function classify(flows, trusted = []) {
  return pairFeatures(flows, { trust: trusted })
    .map((pair) => {
      const index = Math.round(100 * predict(weights, modelVector(pair)));
      const { known, rare, count, bytes, missing, first, last, hints } = pair;
      const tags = pair.stats.tags;
      const telemetry = pair.features.telemetryTerm === 1;
      const regular = pair.features.regular === 1;
      const small = pair.features.smallUploads === 1;
      const service = pair.features.serviceTerm === 1;
      const interval = pair.stats.intervalSeconds;
      const total = pair.stats.totalBytes;
      const reasons = [];
      if (tags.length) reasons.push('Upstream sensitive-data label · ' + tags.join(', '));
      if (hints.length) reasons.push('URL parameter signal · ' + hints.join(', ') + '. Value discarded.');
      if (telemetry) reasons.push('The destination name contains a telemetry term.');
      if (regular) reasons.push('Regular connections about every ' + Math.round(interval) + ' seconds.');
      if (small) reasons.push('Median outbound transfer is 8 KiB or less.');
      if (service) reasons.push('Name resembles a routine network service.');
      if (!known && total >= 1048576) reasons.push('At least 1 MiB sent to an unrecognised destination.');
      reasons.push(
        known
          ? 'Marked expected for this device.'
          : rare
            ? 'Only this device contacted the destination in this sample.'
            : 'Multiple devices contacted the destination in this sample.',
      );
      if (!pair.host.includes('.') || /^\d+\.\d+\.\d+\.\d+$/.test(pair.host))
        reasons.push('No hostname available. Ownership unknown.');
      const status = tags.length
        ? 'Labelled data'
        : hints.length
          ? 'Sensitive field'
          : index >= 60
            ? 'Telemetry'
            : !known && (total >= 1048576 || rare)
              ? 'Review'
              : known
                ? 'Expected'
                : 'Unclassified';
      return {
        device: pair.device,
        host: pair.host,
        status,
        index,
        known,
        rare,
        first,
        last,
        regular,
        count,
        bytes,
        missing,
        reasons,
        priority: {
          'Labelled data': 5,
          'Sensitive field': 4,
          Telemetry: 3,
          Review: 2,
          Unclassified: 1,
          Expected: 0,
        }[status],
      };
    })
    .sort((a, b) => b.priority - a.priority || b.index - a.index || b.bytes - a.bytes);
}

export function parseTrust(lines) {
  return lines
    .split(/\r?\n/)
    .filter((s) => s.trim())
    .map((line) => {
      const parts = line.split(',').map((s) => s.trim());
      const host = hostName(parts.pop());
      if (!host || internal(host) || parts.length > 1 || parts[0] === '')
        throw Error('Enter one hostname or device,hostname per line.');
      return { device: parts[0] ?? '*', host };
    });
}
