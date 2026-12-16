# Build Egress Lens

Act as the software engineer responsible for shipping Egress Lens, a local network privacy monitor for people who administer their own devices. Deliver a working open-source repository with source, tests, documentation and synthetic screenshots. Work in the supplied workspace. Inspect existing files first, preserve unrelated changes, implement each feature, run the tests, fix failures and verify the result in a browser. If the workspace is empty, initialise it. You can complete this brief without an existing Egress Lens checkout.

## 1. Start with a real user journey

A user opens the dashboard on their PC and sees recent outbound connections. They choose a phone that routes through their PC, select an unfamiliar IP address, see its network operator and inspect the evidence behind a warning. They can mark the destination expected, investigate further or explicitly block it for that phone for an hour. They can check blocked activity and undo the rule. From a paired phone they can revisit both pages for 30 days.

The default experience must be useful on a single computer with no gateway, accounts, online lookup, extra packages or administrator permission. Clearly state the coverage of each source. Keep optional features independent. Missing data should produce an explanation and a useful next step. Never fabricate activity, silently enable filtering or include a **Load demo** button.

## 2. Runtime and repository

- Use Node.js ES modules, native HTTP, browser JavaScript, HTML, CSS and the Node test runner. Use built-ins for the application. Target Node 22 and 24, with Node 22.13 or later and built-in SQLite for the optional Linux remote services and full test suite. Use Python 3.9+ standard library for the directory builder and Linux helpers.
- Provide `node server.js` and `npm start`. Bind the dashboard to `127.0.0.1:8472` by default. Support a configurable local UI port. Reuse the primary collector when opening a secondary dashboard. Avoid duplicate alerts.
- Put browser assets and pure shared parsing, feature extraction, scoring and reputation modules in `web/`. Put collection, feedback, pairing and privileged helper integration in `live/`. Use `scripts/`, `eval/`, `test/` and `docs/` for their respective responsibilities.
- Provide `node scan.js`, `npm run networks`, `npm run firewall` and `npm test`. Include optional Linux user service templates, a daily directory refresh timer and dashboard/test entries in `paseo.json`. Keep the default startup free of network changes and directory downloads.
- Keep credentials, real traffic, exports, captures, feedback, databases, generated directories and machine-specific settings out of source control. Store state in `private/` with restrictive permissions. Use paths relative to the installation or explicit configuration.

Use these service contracts so the UI, CLI and workers can be tested separately.

| Interface | Required behaviour |
| --- | --- |
| Dashboard `GET /live` | Return a bounded snapshot with observation time, platform, source health, covered devices, cached neighbours, flows, warnings, feedback, expected rules and truncation state. |
| Dashboard `POST /feedback` | Accept only a validated device, host and review action from the local UI. The stored actions are `allow`, `flag` and `block`. The last means **Mark suspect**. |
| Dashboard `GET /gateway` and `POST /gateway` | Provide local status and explicit enable or disable actions. Reject stale network selections. |
| Dashboard `GET /reputation-data.js` | Serve the validated compressed directory as data, never executable code. Handle a missing directory without breaking the traffic view. |
| Firewall `POST /api` | Use an allowlist of state, rule and local administrative actions. Return user-safe errors and a server-confirmed snapshot. |
| Meshnet `POST /egress-lens/session` | Handle pairing, status and sign-out on both ports. Share one session authority. Prefix protected remote paths with `/egress-lens/`. |

## 3. Design the dashboard

Create a quiet monochrome application with white frosted surfaces, near-black text, soft grey layers, fine borders, restrained shadows and a subtle abstract background. Use a compact circular lens mark, readable system typography, generous spacing and small, labelled status indicators. Reserve colour for meaningful states. Maintain contrast without backdrop blur. Avoid decorative charts, excessive blue and remote fonts or analytics.

- Build a common header with **Traffic**, **Networks**, **Payloads** and **Devices**. Surface live, paused, imported, limited, stale and disconnected states. Show the observation window, data sources, recent warnings and relevant controls. Keep the gateway, firewall and pairing states independent.
- **Traffic** shows total measured uploads, unique destinations and active devices, then a searchable, paginated list and a detail inspector. Filter by device and finding. Sort by latest activity, bytes or priority. Preserve selection, scroll and focus during refresh. Provide pause, resume, import, return to live and JSON export.
- The inspector has **Overview**, **Network**, **Payload** and **Records**. Include the device, hostname, observed IPs, timestamps, count, known byte totals, missing samples, protocol and port when supplied, a time chart and plain-language reasons. Selecting a network, device or threat finding should open the relevant connections.
- **Networks** aggregates by operator and IP. **Devices** separates sources with measured traffic from cached neighbours. **Payloads** searches only imported previews and explains unavailable bodies.
- At phone widths replace split panes with a full-width detail view and a clear back action. Support touch, keyboard navigation, visible focus, accessible labels, reduced motion, long IPv6 addresses and long hostnames. Test at 360, 390, 768 and 1440 pixels. Avoid horizontal page scrolling.

## 4. Collect and normalise traffic

Read established TCP connections every two seconds. Refresh the local neighbour cache every 30 seconds. Use Linux `ss` and `ip`, macOS `netstat` and `arp`, and Windows PowerShell `Get-NetTCPConnection` and `Get-NetNeighbor`. Run fixed commands with separate arguments, timeouts and bounded output. Handle missing commands and permissions gracefully.

On Linux establish a baseline, subtract reported retransmissions and count positive deltas per stable socket. Avoid treating repeated observations of one open socket as fresh connections. On macOS and Windows display missing byte counts as an em dash. Treat partially measured totals as lower bounds. State that short connections, UDP and tunnels can limit coverage. A cached neighbour is insufficient evidence of traffic.

Keep a rolling 15-minute window with a 25,000-record live cap and a truncation indicator. Bound history and caches. Poll without overlapping work and ignore late responses after switching sources. Support gzip for large snapshots. The UI should recover after collector interruptions.

Support one optional network source at a time in `private/live.json`. Accept rolling sensor files or NetFlow v5 from a configured exporter on a specific private interface and port. Validate packet structure, source, ages and directions. Include a gateway-only option to avoid double counting. Provide an opt-in Linux gateway as a separate source when no external feed is configured. Include a read-only router integration guide, explicit configuration previews and rollback guidance for supported exporters. Keep real router changes out of setup and tests.

Use one internal flow shape. The following synthetic record illustrates the fields. Keep absent measurements null and optional fields optional.

```json
{
  "ts": 1797321600000,
  "device": "Studio tablet",
  "host": "metrics.example",
  "bytes": 1024,
  "port": 443,
  "proto": "tcp",
  "hints": [],
  "tag": ""
}
```

Retain the observed IP separately if the log supplies both IP and hostname. Support IPv4 and IPv6, optional labels and existing TLS fingerprint metadata. Validate timestamps, lengths, hostnames, addresses and numeric fields. Distinguish invalid, excluded and unmatched inputs. Count only relevant outbound observations. Never send an imported hostname to a resolver.

## 5. Private imports, payloads and CLI

- Parse quoted CSV, JSON Lines, Zeek JSON connection, HTTP and TLS logs, and Suricata EVE flows and metadata. Join records by the correct source ID and endpoints across files. Preserve large identifiers losslessly. Count flow bytes once. Fall back to IP when recorded names conflict.
- Accept ISO timestamps with time zones, Unix seconds or milliseconds. Bound snapshots to 32 MiB and 200,000 records. Offer file watching where supported and manual import everywhere. Keep imports separate from live state.
- Accept HAR and application logs containing request bodies in the browser. Show JSON, form and text previews. Skip binary, multipart, malformed and oversized inputs with an explicit reason. Cap each preview at 64 KiB and the combined preview budget at 4 MiB.
- Recursively mask common secret fields, authentication headers, cookies, passwords, keys and tokens. Signal populated sensitive query fields by category and discard their values. Escape all untrusted content. Warn that masking is best effort. Keep bodies in the importing tab only. Exclude them from exports, feedback, notifications, server snapshots and remote APIs. Never intercept or decrypt HTTPS.
- Support `node scan.js <files...> --json`, human-readable output, `--help`, `--watch=30`, `--trust=expected.txt`, `--feedback=private/feedback.jsonl` and `--export-labels`. Reuse the browser’s analysis code. Report parse counts and per-pair findings. Clearly label synthetic CLI fixtures.

## 6. Explain every finding

Group by exact device and normalised destination. Calculate counts, first and last timestamps, median and maximum upload, measured fraction, timing gaps, number of distinct contacting devices, sensitive hints and expected-host matches. Match expected hosts exactly, globally or per device. Keep trust, telemetry, threat evidence and actual firewall rules separate.

For repeatable scoring, implement a small deterministic logistic model. Use these five binary inputs in order.

1. The hostname contains a dot- or hyphen-delimited term from metrics, insights, events, beacon, analytics, telemetry, tracking, diagnostics, crashlytics, stats, collect or pixel.
2. At least three gaps have been observed, their median is at least three seconds, and at least 80% are within 15% of the median.
3. At least four observations exist.
4. At least 80% have measured sizes and the median measured upload is at most 8 KiB.
5. A hostname term matches ntp, time, dns, update, updates, cdn, ocsp or backup.

Each synthetic training string is five input bits followed by the target bit. Preserve duplicates.

```text
111101 101101 101001 100101 011101 011101 111001 100000 011110 011010
001100 000100 000000 011000 001000 001110 111111 000010 000110 001010
```

Initialise the intercept and five weights to zero. Run 600 full-batch steps. For each step sum the gradients of logistic loss over all rows, add 0.12 times each non-intercept weight, then subtract 0.09 times the resulting gradient. Round 100 times the sigmoid output to get the review score. Explain that synthetic training gives no measured production accuracy.

Assign the first applicable status in the following order.

| Status | Condition |
| --- | --- |
| Labelled data | An upstream sensitive category exists |
| Sensitive field | A populated sensitive query field was observed |
| Telemetry | Score of at least 60 |
| Review | Unexpected and either unique to one device in this snapshot or at least 1 MiB uploaded |
| Expected | Matching expected-host rule |
| Unclassified | Remaining observations |

Keep all supporting reasons visible. Add **Allow**, **Flag** and **Mark suspect** as feedback decisions. Persist validated local decisions to an append-only JSONL log. Use the latest valid decision per pair, serialise concurrent writes and skip corrupt records with a count. Apply Allow on the next tick. Feedback must never install a firewall rule.

Alert on sensitive signals, unexpected likely telemetry, six or more regular observations with unknown sizes, and unexpected uploads of at least 5 MiB. Suppress repeats per device, host and signal until absent for 15 minutes. Allow independent escalations. Retain up to 100 warnings for an hour. Batch privacy-preserving desktop notifications over 30 seconds.

## 7. Analyse IP addresses and possible abuse locally

- Maintain a sourced domain suffix map with owner and purpose. Support a validated private overlay. Match the longest suffix on DNS label boundaries. Display matches as attribution hints.
- Build an optional local IPv4 and IPv6 index from IPtoASN, AWS, Google Cloud and Spamhaus DROP and ASN-DROP. Download public datasets only. Never submit observed addresses, hostnames or payloads. Validate structure, timestamps, ranges and completeness. Replace the last good compressed index atomically. Keep dates, attribution and dataset terms visible. Treat downloaded descriptions as data.
- Make daily refresh opt-in. Recheck visible tabs daily and allow manual refresh. Warn about ASN data older than 30 days. Skip missing, future-dated, invalid or older-than-72-hour DROP advisories. Distinguish unavailable coverage from a completed check with no matches.
- Display canonical address, address family, special-use classification, range, ASN, operator, registration country, applicable cloud provider, region and services, advisory evidence, devices, recorded names and usage. Keep registration country distinct from physical location.
- **Threat scan** reviews the full live or imported snapshot even when table filters are active. Show the number of public IPs, operators and records actually checked. Explain IP range and ASN hits. Flag direct TCP destination port 25 activity. At five distinct mail destinations from one device in the snapshot, report possible bulk sending. Count unique destinations and allow for legitimate mail servers. Do not infer mail activity when port metadata is missing. Explain that these signals cannot establish intent or prove a device is safe. Require a separate user decision for any block.

## 8. Optional Linux Wi-Fi gateway and firewall

Design for a Linux PC whose internet connection and opted-in clients share the same trusted Wi-Fi network. Leave monitoring unprivileged. Expose **Enable gateway** only on the PC when supported. Validate the current NetworkManager profile, interface, private IPv4 subnet, route, forwarding prerequisites and tool availability. Display the client configuration and recovery steps. Require a local administrator prompt before starting a narrowly scoped transient helper. Never edit router DHCP or enrol other devices automatically.

Clients opt in by selecting the PC’s Wi-Fi address as their IPv4 gateway. Keep their own unique addresses and explain address reservations. Count outbound forwarded bytes per client and destination before address translation. Count TCP destination port 25 separately to support mail checks without double counting. Scope forwarding and NAT to the selected link. Leave unrelated host networking untouched. Restore owned changes on shutdown, profile change and failed startup. Explain what to restore on clients before stopping the PC.

Use a separate loopback console on port 8473. Starting it must leave the running monitor and gateway alone. Only local controls can start and stop enforcement. Default to filtering off and an empty rule set. Never perform live network changes during development or verification.

- Let an operator prefill a rule from the connection inspector or create one manually. Require an explicit submit action. Support a public IPv4 address, a network operator’s mapped IPv4 ranges or a domain including its subdomains. Warn before broad operator blocks.
- Apply to one eligible LAN client or all gateway clients. Validate on the server and again in the helper. Reject the router, PC, network and broadcast addresses as client targets. Normalise international domain names and reject URLs, wildcards and local names.
- Offer 15 minutes, 1 hour, 24 hours or until removed. Store rule IDs, profile binding, scope, creation time and absolute expiry in `private/firewall.json`. Reject duplicates. Enforce limits of 128 rules and 65,536 address intervals. Expire temporary rules independently of browser polling.
- Apply IPv4 changes atomically in a dedicated nftables table. Scope to forwarded client traffic. Leave the host and IPv6 outside that scope. Recheck operator mappings when directories change. Support unblocking even when a directory is unavailable. Keep saved, pending, active, expired, wrong-network and failed states distinct. Require worker acknowledgement before reporting enforcement.
- Offer an optional DNS filter on the PC’s Wi-Fi address for authorised LAN clients using UDP and TCP port 53. Forward permitted questions to the existing router. Refuse exact blocked domains and their descendants on label boundaries. Respect per-device scope. Bound concurrent work, question size and timeouts. Report a port conflict clearly. Explain how to set and restore client DNS, including the limits of cached answers, alternate resolvers, encrypted DNS and VPNs.
- Show the latest 200 grouped block events in memory with timestamp, client, destination, kind and count. Distinguish refused DNS requests from dropped packets. Provide **Unblock** in one action and explain overlapping rules. Show no invented events.

## 9. One pairing for the entire remote app

Keep loopback access available for recovery. Make the optional Linux Meshnet listeners private to the selected NordVPN Meshnet interface. Recheck allowed incoming peers, own-account membership and pinned public-key fingerprints every 30 seconds. Reject unapproved peers before serving a pairing form. Never bind a management service to every network interface.

On the PC, **Remote access → Pair phone** creates a cryptographically random eight-digit code. It is single-use, expires in two minutes and allows five attempts total across both services. Support terminal pairing and revocation when only the dashboard is installed. A fresh local code supersedes the previous code.

A paired browser can move between traffic on port 8472 and firewall on 8473 on the same Meshnet host for **30 days from pairing**. Use a common application path such as `/egress-lens/`, a host-only HttpOnly cookie with a 2,592,000-second lifetime, an explicit SameSite policy and a high-entropy opaque token. Store only token digests, peer bindings and expiry in a local SQLite database with restrictive permissions. Use transactions for single-use codes, attempt limits and revocation. Survive service and browser restarts. Re-pairing a peer replaces its prior session. Revalidate identity and expiry on every protected request. Explain the same-host requirement, the trust placed in services on that host and the private transport assumption.

- Authorise the dashboard and firewall server-side, including live data, exports and direct API routes. Expose only the minimal pairing resources before login. Never put secrets in URLs, logs or JavaScript-accessible storage.
- Keep the remote dashboard read-only. Allow paired browsers to inspect, add and remove rules. Reserve gateway and firewall activation, feedback writes, router administration, code generation and global revocation for the PC.
- **Sign out** ends the browser session across both pages. **Revoke access** invalidates every session and pending code. Revalidate paused pages and returning tabs. Hide protected information on loss of access.
- Validate host, origin, HTTP method, content type, request sizes and same-origin request headers. Use an explicit asset allowlist, restrictive CSP, anti-framing, no-store and no-referrer policies. Never proxy arbitrary paths, forward raw browser credentials upstream or pass browser-supplied commands to a privileged process.

## 10. Verify the product and deliver it

Implement in working increments. Start with parsing, CLI and the local dashboard. Add native collection, alerts, private imports, network analysis and threat review. Then add the isolated Linux gateway, firewall, DNS and pairing. Keep the default app runnable throughout.

Use these synthetic records as a minimum smoke test. Include a richer labelled fixture for model evaluation. Use expected and benign as clean labels, and telemetry, sensitive and suspect as concerning labels. Keep ground truth out of score inputs.

```csv
timestamp,device,destination,bytes_out,sensitive_category
2026-01-01T12:00:00Z,Studio tablet,metrics.example,1024,
2026-01-01T12:01:00Z,Studio tablet,metrics.example,1024,
2026-01-01T12:02:00Z,Studio tablet,metrics.example,1024,
2026-01-01T12:03:00Z,Studio tablet,metrics.example,1024,
2026-01-01T12:04:00Z,Office laptop,updates.example,,
2026-01-01T12:05:00Z,Hall camera,relay.example,512,location
```

Expect six records and three device–destination groups. The tablet has four regular observations, 4,096 measured bytes and a Telemetry finding. The laptop has unknown bytes. The camera has a Labelled data finding. Applying an expected-host rule to the camera must leave that sensitive finding visible.

Prove the following before declaring success.

1. Run the CLI and the browser on the same fixtures. Check grouping, missing measurements, exact trust matches, duplicate and malformed input, protected fields, notification suppression, export privacy and parity between the two analysis paths.
2. Provide a labelled evaluation command such as `node eval/evaluate.js --data=eval/fixtures/labelled-sample.jsonl --threshold=60 --json`. Report clean, concerning, mixed and unlabelled pairs, confusion counts, precision, recall, F1, false-positive rate per device, AUC, Brier score and calibration bins. Exclude mixed and unlabelled pairs from binary metrics. Keep evaluation independent of training.
3. Test directory boundaries, unmapped ranges, stale lists, operator matches, a failed refresh preserving the last good index, SMTP duplicates and sources without ports. Use small synthetic directories in CI. Verify that imports and threat checks send no observed data off the machine.
4. Test pairing in both directions, expiry just before and at day 30, simultaneous code attempts, peer changes, restart persistence, sign-out, revocation, direct API denial and rejected cross-origin writes. Check that local administration still works without Meshnet.
5. Run a separate Linux integration script in disposable network namespaces with a simulated phone, gateway and router. Prove forwarding, counters, per-client and all-client filtering, allowed and denied DNS over both transports, expiry, manual unblock and rollback. Verify that the gateway still forwards when filtering stops. Never use the operator’s live network for these tests.
6. Test the UI at desktop and mobile widths with keyboard and touch. Verify empty feeds, missing directory, disconnected monitor, rejected administrator prompt, inactive filtering, saved rules and a paired mobile session. Capture polished screenshots with fictional devices and synthetic records only.
7. Run tests from a clean checkout on Windows, macOS and Linux with Node 22 and 24 in CI. Include a README, quick start, platform matrix, privacy and security notes, gateway and DNS recovery, setup guides, evaluation instructions, contribution guide and 0BSD license. Respect third-party dataset terms. Inspect the release for private files and hard-coded personal data.

End with a concise delivery report covering how to start each service, what works on each OS, exact tests run, any verified failures or untested dependencies, and how to undo optional network changes. Leave deployment, privileged activation and public publication under the operator’s control.
