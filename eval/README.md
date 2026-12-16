# Egress Lens evaluation harness

`eval/evaluate.js` measures the current telemetry score (`web/model.js`, unchanged weights) and
the evidence-rule layer on **labelled flows**, using metrics that can be checked by hand. It is a
measurement tool only: it does not train, tune, or change the classifier.

## Data input

A labelled flow file is UTF-8 **JSONL** (one JSON object per line, blank lines and `#` comments
skipped) or **CSV** with a header. Both are parsed with `web/parse.js`, so the same host/IP
validation, byte handling, and exclusion rules apply. Fields:

| field | required | notes |
| --- | --- | --- |
| `timestamp` | yes | ISO 8601 with timezone, or Unix seconds/milliseconds |
| `device` | yes | local identifier (string, up to 120 chars) |
| `destination` | yes | hostname or IP literal, no path; internal/local hosts are excluded by the parser |
| `bytes_out` | no | integer >= 0, or `null` / empty when unknown |
| `sensitive_category` | no | upstream sensitive-data tag (e.g. `location`, `credential`) |
| `label` | yes for evaluation | `expected`, `benign`, `telemetry`, `sensitive`, or `suspect` |

CSV header: `timestamp,device,destination,bytes_out,sensitive_category,label`.

Optional fields understood by `web/parse.js` but not needed for the labelled-flow schema:
`label` is retained on each parsed flow when valid (invalid values are dropped, not fatal).
Rows that fail parsing are counted in `parse.invalid`; excluded (internal, inbound, zero-byte
without tag/hint) rows are counted in `parse.excluded`; grouped records that never receive a
flow record are counted in `parse.unmatched`.

## Label mapping and gold rule

- **Concerning** labels: `telemetry`, `sensitive`, `suspect`.
- **Clean** labels: `expected`, `benign`.
- **Gold label per (device, host) pair**, computed only from the labelled flows in that pair:
  - any concerning flow -> `concerning` (positive)
  - only clean flows -> `clean` (negative)
  - both clean and concerning flows -> `mixed`, counted and **excluded** from the primary metrics
  - no labelled flow -> `ignored`, counted and excluded (it still contributes features to the
    flow set; it is simply not a scored pair)
- A parsed grouped record whose labels conflict is marked `mixed` by `parse.js`; the harness
  treats that flow as both clean and concerning, so its pair is `mixed`.
- Scoring always calls `classify(flows, [])` with **empty trust**, so an `expected` label can
  never be suppressed by a trust rule (no label leakage). Trust rules are for the live product.

## Metrics

All metrics are computed over the evaluated pairs (`positive` + `negative`); `mixed` and
`ignored` pairs are never in a confusion matrix. Ratios with a zero denominator are reported as
`null` (JSON) / `n/a` (text) rather than 0.

- **Telemetry-score detection** at `--threshold` (default `60`, the product's `Telemetry` cutoff):
  predicted positive when the pair's `index >= threshold`. Reports `tp, fp, tn, fn, precision,
  recall, f1, fpr, accuracy` where `precision = tp/(tp+fp)`, `recall = tp/(tp+fn)`,
  `f1 = 2PR/(P+R)`, `fpr = fp/(fp+tn)`, `accuracy = (tp+tn)/count`.
- **Evidence-rule layer** (secondary): predicted positive when the pair's `status` is one of
  `Labelled data`, `Sensitive field`, `Telemetry` (independent of the numeric threshold). Same
  confusion fields. This layer shows what the status rules catch that the score misses.
- **ROC-AUC** of `index`: rank-based with average ranks for tied scores (the Mann-Whitney
  statistic). `null` if either class is absent. Perfect separation = 1, all ties = 0.5.
- **Brier score**: mean squared error of `index / 100` against the binary gold label (lower is
  better; 0 = perfect, 0.25 = always saying 0.5). Note the model's score is a ranking signal, not
  a calibrated probability, so Brier is a rough indicator only.
- **Calibration table**: 10 equal-width bins over `index / 100` (`[0,0.1) ... [0.9,1.0]`, the last
  bin is closed at 1). Each row reports `lo`, `hi`, `count` (number of evaluated pairs in the bin),
  `meanScore` (mean predicted probability), `positiveRate` (fraction of concerning pairs). Bins
  sum to the evaluated pair count.
- **Per-device FPR**: for devices with at least one clean (negative) pair: `pairs` (evaluated),
  `clean`, `concerning`, `falsePositives`, `fpr = falsePositives / clean`.
- **Per-gold-class counts** (`byGoldClass`): number of labelled pairs that contain at least one
  flow with each of the five labels (a mixed pair appears under both its clean and concerning
  labels; ignored pairs are absent).
- **Pair counts**: `total` = distinct (device, host) pairs among parsed flows = `positive +
  negative + mixed + ignored`.

## Running

```sh
node eval/evaluate.js --data=eval/fixtures/labelled-sample.jsonl
node eval/evaluate.js --data=eval/fixtures/labelled-sample.jsonl --threshold=60 --json
```

- Without `--json`: compact human-readable text tables on stdout.
- With `--json`: **one** deterministic JSON object on stdout and nothing else. Keys, in order:
  `file`, `threshold`, `parse`, `pairCounts`, `byGoldClass`, `score`, `evidence`, `auc`, `brier`,
  `calibration`, `perDevice`.
- Missing `--data`, an unreadable file, invalid `--threshold`, or an input that yields no parsed
  flows: a clear message on stderr, exit code 2, no stack trace. Errors on stdout are never
  printed in `--json` mode.

Example fixture `eval/fixtures/labelled-sample.jsonl` (41 synthetic flows, 5 devices, all five
labels, `.example` hosts and documentation IPs only) includes a mixed-label pair
(`Kitchen speaker -> mixed.relay.example`) and several pure-negative pairs. The harness scores
it as 11 pairs: 5 positive, 5 negative, 1 mixed; 3 TP / 1 FP / 4 TN / 2 FN at threshold 60.

## Limitations

- **Pair-level aggregation**: a pair of 20 flows is one sample; a single concerning flow marks
  the whole pair concerning for scoring. Gold labels are pair-level, not flow-level.
- **No train/test split**: the logistic weights in `web/model.js` were fitted on synthetic rows
  and are not refit here; this harness only measures. A labelled file using the same synthetic
  patterns as training would look better than it should on new traffic.
- **Small sets are uncalibrated**: with a handful of pairs, AUC, Brier, FPR and per-device FPR
  have wide uncertainty; per-device FPR with one clean pair is 0 or 1.
- **Threshold 60 is the product cutoff**, not a statistically optimised operating point; the
  calibration table and AUC are the honest way to pick another threshold yourself with
  `--threshold=`.
- **Label quality is assumed**: the harness trusts the `label` column. It does not verify that a
  flow is really telemetry or benign.
- **Synthetic fixture only**: `eval/fixtures/labelled-sample.jsonl` is illustrative; real
  labelled exports come from the feedback flow (`scan.js --export-labels`, added by the feedback
  stream), not from this fixture.
- The evidence-rule layer and the score layer share information (a `telemetry`-named host raises
  the score and flags the `Telemetry` status); they are compared as different decision rules on
  the same pairs, not as independent evidence.
