// Pure metric functions for the evaluation harness. No I/O, no dependencies.
// Ratios with a zero denominator are reported as null (undefined), never as 0.

export const ratio = (num, den) => (den === 0 ? null : num / den);

// Binary confusion matrix + derived rates.
// labels: boolean[] (true = concerning); predicted: boolean[].
export function confusion(labels, predicted) {
  if (!Array.isArray(labels) || !Array.isArray(predicted) || labels.length !== predicted.length)
    throw Error('labels and predicted must be arrays of the same length');
  let tp = 0,
    fp = 0,
    tn = 0,
    fn = 0;
  for (let i = 0; i < labels.length; i++) {
    const y = Boolean(labels[i]),
      p = Boolean(predicted[i]);
    if (y && p) tp++;
    else if (!y && p) fp++;
    else if (y && !p) fn++;
    else tn++;
  }
  const precision = ratio(tp, tp + fp);
  const recall = ratio(tp, tp + fn);
  const f1 =
    precision === null || recall === null
      ? null
      : precision + recall === 0
        ? 0
        : (2 * precision * recall) / (precision + recall);
  return {
    count: labels.length,
    tp,
    fp,
    tn,
    fn,
    precision,
    recall,
    f1,
    fpr: ratio(fp, fp + tn),
    accuracy: ratio(tp + tn, labels.length),
  };
}

// Telemetry-score detection: predicted positive when score >= threshold.
export function confusionAtThreshold(labels, scores, threshold) {
  if (!Array.isArray(scores) || scores.length !== labels.length)
    throw Error('labels and scores must be arrays of the same length');
  return { threshold, ...confusion(labels, scores.map((s) => s >= threshold)) };
}

// Rank-based ROC-AUC with average ranks for tied scores.
// null when either class is absent.
export function rocAuc(labels, scores) {
  if (!Array.isArray(labels) || !Array.isArray(scores) || labels.length !== scores.length)
    throw Error('labels and scores must be arrays of the same length');
  const nPos = labels.reduce((n, y) => n + (y ? 1 : 0), 0);
  const nNeg = labels.length - nPos;
  if (nPos === 0 || nNeg === 0) return null;
  const order = labels
    .map((lab, i) => ({ lab: Boolean(lab), score: scores[i] }))
    .sort((a, b) => a.score - b.score);
  let rankSum = 0;
  let i = 0;
  while (i < order.length) {
    let j = i;
    while (j + 1 < order.length && order[j + 1].score === order[i].score) j++;
    const averageRank = (i + 1 + j + 1) / 2;
    for (let k = i; k <= j; k++) if (order[k].lab) rankSum += averageRank;
    i = j + 1;
  }
  return (rankSum - (nPos * (nPos + 1)) / 2) / (nPos * nNeg);
}

// Brier score: mean squared error of probabilities in [0, 1] against binary labels.
export function brier(labels, probabilities) {
  if (!Array.isArray(labels) || !Array.isArray(probabilities) || labels.length !== probabilities.length)
    throw Error('labels and probabilities must be arrays of the same length');
  if (!labels.length) return null;
  let sum = 0;
  for (let i = 0; i < labels.length; i++) {
    const d = probabilities[i] - (labels[i] ? 1 : 0);
    sum += d * d;
  }
  return sum / labels.length;
}

// Fixed-width calibration table: bins [0, 1/bins), ..., last bin closed at 1.
export function calibration(labels, probabilities, bins = 10) {
  if (!Array.isArray(labels) || !Array.isArray(probabilities) || labels.length !== probabilities.length)
    throw Error('labels and probabilities must be arrays of the same length');
  if (!Number.isInteger(bins) || bins < 1) throw Error('bins must be a positive integer');
  const table = Array.from({ length: bins }, (_, i) => ({
    lo: i / bins,
    hi: (i + 1) / bins,
    count: 0,
    sum: 0,
    positives: 0,
  }));
  for (let i = 0; i < labels.length; i++) {
    const p = probabilities[i];
    let b = Math.floor(p * bins);
    if (!Number.isFinite(b) || b < 0) b = 0;
    if (b >= bins) b = bins - 1;
    const row = table[b];
    row.count++;
    row.sum += p;
    if (labels[i]) row.positives++;
  }
  return table.map((row) => ({
    lo: row.lo,
    hi: row.hi,
    count: row.count,
    meanScore: row.count ? row.sum / row.count : null,
    positiveRate: row.count ? row.positives / row.count : null,
  }));
}

// Per-device false-positive rate over devices with at least one clean pair.
// records: [{ device, gold: boolean (true = concerning), predicted: boolean }]
export function perDevice(records) {
  const by = new Map();
  for (const r of records) {
    if (!by.has(r.device))
      by.set(r.device, { device: r.device, pairs: 0, clean: 0, concerning: 0, falsePositives: 0 });
    const d = by.get(r.device);
    d.pairs++;
    if (r.gold) d.concerning++;
    else {
      d.clean++;
      if (r.predicted) d.falsePositives++;
    }
  }
  return [...by.values()]
    .filter((d) => d.clean > 0)
    .map((d) => ({
      device: d.device,
      pairs: d.pairs,
      clean: d.clean,
      concerning: d.concerning,
      falsePositives: d.falsePositives,
      fpr: d.falsePositives / d.clean,
    }))
    .sort((a, b) => (a.device < b.device ? -1 : a.device > b.device ? 1 : 0));
}
