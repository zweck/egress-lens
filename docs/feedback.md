# Feedback labels

The feedback store records the user's decision about a device–host pair. It is an append-only
JSON Lines file outside Git at `private/feedback.jsonl`, created with directory mode `0700` and
file mode `0600` on Unix. Windows uses the folder’s access controls. The optional Meshnet bridge exposes current decisions to paired browsers on approved peers.

## File format

One JSON object per line:

```json
{"v":1,"at":1797369000000,"device":"TV","host":"metrics.example","action":"allow"}
```

- `v`: format version, currently `1`.
- `at`: decision time, Unix milliseconds.
- `device`: local device identifier, non-empty, at most 120 characters, no control or formatting
  characters.
- `host`: public hostname normalised by `hostName()` in `web/parse.js`; internal, local and
  malformed names are rejected.
- `action`: `allow`, `flag` or `block`.

The latest valid line for each `(device, host)` pair wins. Malformed lines are skipped and counted
when the file is read; they never stop the monitor or CLI. `FeedbackStore` in `live/feedback.js`
validates with `validateDecision()`, serialises concurrent appends, and exposes `decisions()`,
`expectedRules()`, `summary()` and the `corrupt` line count.

## What decisions mean

| Action | Meaning |
| --- | --- |
| `allow` | Expected/trusted destination for this device. Feeds the expected rules on the next monitor tick. |
| `flag` | Suspicious destination; kept as a labelled example and marked in the dashboard. |
| `block` | Destination marked suspect; kept as a labelled example and marked in the dashboard. **Records intent only — this release does not enforce blocks or change traffic.** |

`flag` and `block` do not alter classification or alerting beyond the visible marker. Allow rules
only suppress review/transfer prompts, as with config `expected` rules; telemetry scores and
sensitive-field findings stay visible. `private/live.json` `expected` entries still require the
manual edit + restart they needed before. The dashboard **Allow** button opts a pair in without a
restart.

## HTTP API

Loopback dashboard only (`127.0.0.1`), request body limit 2048 bytes:

```http
POST /feedback
X-Egress-Lens: 1
Content-Type: application/json

{"device":"TV","host":"metrics.example","action":"allow"}
```

Success returns `200 {"ok":true,"decision":{"device":"TV","host":"metrics.example","action":"allow","at":1797369000000}}`.
Validation or JSON errors return `400 {"error":"..."}`; an oversized body returns `413`; a
cross-origin or missing-header request returns `403`. `Cache-Control: no-store` is set on
responses. The Meshnet bridge handles its own pairing requests and forwards only GET and HEAD to the monitor.

When the dashboard server is not the primary monitor (it proxies to the monitor on
`127.0.0.1:8472`), it forwards the POST with the same headers and body and relays the status and
body back.

## Label export

`node scan.js --feedback=private/feedback.jsonl --export-labels <flow files>` prints labelled-flow
JSONL to stdout for flows whose `(device, host)` has a decision:

- `allow` → `label: "expected"`
- `flag` or `block` → `label: "suspect"`

Each line is `{"timestamp":"<ISO>","device":"...","destination":"<host>","bytes_out":<number|null>,"sensitive_category":"<flow tag or empty>","label":"..."}`.
Only JSONL goes to stdout; errors go to stderr.

## Privacy

Decisions stay in `private/` (ignored by Git) or in the test's temporary directory. The file
contains only local device identifiers, destination hostnames, actions and timestamps — no URLs,
payloads or packet captures. Keep it with the rest of your local data and do not commit or share
it. Deleting the file clears the feedback history; the monitor reads it at startup, so restart the
monitor after manual edits.
