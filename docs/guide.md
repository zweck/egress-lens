# Egress Lens user guide

[Quick start](../README.md#quick-start) · [Router setup](router.md) · [Privacy](#privacy-and-limits)

## Live view and alerts

The service samples every two seconds and the page polls every two seconds. LAN visibility refreshes every 30 seconds from cached IPv4 neighbours. No active discovery packets are sent. Cached devices may have left or changed IP. Silent devices may never appear. Open **Devices** to distinguish cached addresses from sources with actual flow records. The gateway status becomes stale after two minutes without records.

| Platform | Local observations | Desktop alerts |
| --- | --- | --- |
| Linux | iproute2 ss and ip, including sent byte changes on established TCP sockets | notify-send with a working desktop notification service |
| macOS | netstat and arp, established TCP connections only | osascript with notification permission |
| Windows | Windows PowerShell Get-NetTCPConnection and Get-NetNeighbor, established TCP connections only | Windows Forms tray notifications in an interactive session |

The local sampler can miss short connections, UDP, QUIC and traffic hidden in tunnels. Local TCP records include the peer IP and destination port. They do not identify a hostname or process. Local TCP may include replies on incoming connections. Linux starts with a byte-counter baseline and counts observed changes, excluding reported retransmissions. Windows and macOS report unknown bytes. Neither connection counts nor sizes identify encrypted content. The test suite exercises the host socket reader and includes fixtures for all three systems.

The view covers 15 minutes. Alerts cover sensitive labels, populated query fields, likely telemetry, unexpected transfers of at least 5 MiB, and six or more regularly spaced connections when sizes are unavailable. An expected host suppresses transfer and telemetry notifications. Sensitive warnings remain enabled. New signals can escalate independently. Each signal must be absent for 15 minutes before it warns again for that pair. Pop-ups group events within 30 seconds and omit addresses. Review **Warnings** for details from the last hour (up to 100 events). Restarting clears history and the TCP baseline.

On the local live dashboard, use **Allow**, **Flag** or **Mark suspect** in the connection details to save a decision for that device–host pair. The latest decision per pair wins. **Allow** adds the pair to the expected rules on the next monitor tick, without a restart; **Flag** and **Mark suspect** mark it in the list. Decisions stay local in `private/feedback.jsonl` (mode 0600 on Unix) and can be exported as labelled examples. **Mark suspect** records a decision without changing firewall rules. Decisions on an imported snapshot stay in the browser tab.

## IP analysis

Open **Networks** for the list of destination network operators ranked by measured outbound traffic. Select a network to filter **Traffic** by its autonomous system number (ASN). You can search the connection list for an IP, operator, country, cloud region, service label or ASN. The **Network** tab in the inspector shows the address range, registration, activity, other observed devices and applicable advisory information. The report includes the matched addresses, operators and source dates. An IP match identifies infrastructure. Many applications share cloud networks.

Run `npm run networks` with Python 3.9 or newer to build or refresh the directory. The command fetches public datasets, validates their ranges and record counts, and replaces the previous index only after a successful build. Open tabs recheck the local directory every 24 hours while visible. Reload to pick up a manual update immediately. No gateway restart is required. The generated file `private/networks.js` contains only public directory data. The dashboard serves it as `/reputation-data.js` on both approved interfaces. This is the only generated data file exposed through that path. The local collector and traffic view work without the file.

[IPtoASN](https://iptoasn.com/) provides IPv4 and IPv6 ranges and AS descriptions under PDDL. The country field describes the routing organisation. It cannot pinpoint a server. Prefix matches use the published [AWS](https://ip-ranges.amazonaws.com/ip-ranges.json) and [Google Cloud](https://www.gstatic.com/ipranges/cloud.json) ranges. Multiple service labels may apply to a single address. The browser compares observed addresses against [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) locally. [DROP terms](https://www.spamhaus.org/drop/terms/) apply. The dashboard displays feed dates, marks advisory lists older than 72 hours as outdated and flags ASN data over 30 days old. A match warrants review. An absent match offers no assurance of safety. These checks do not enforce firewall rules or change the telemetry score.

For an optional daily refresh at the standard desktop installation path, install the supplied user service and timer from `live/egress-lens-networks.{service,timer}` in your systemd user unit directory. Reload the user manager and enable the timer with `systemctl --user enable --now egress-lens-networks.timer`. Disable it with `systemctl --user disable --now egress-lens-networks.timer`. Updates request the public datasets only. There are no per-destination requests.

## Destination reputation

The connection details show a destination reputation entry when the hostname matches the local map in `web/reputation.js`: owner and purpose, for example `Google · analytics` matched on `google-analytics.com`. The map is hand-curated from vendor documentation and public lists, with a source URL per entry; see [docs/reputation.md](reputation.md) and [docs/feedback.md](feedback.md). Matching is case-insensitive and only on dot boundaries; the longest suffix wins. Add site-specific entries in `private/reputation.json` (an array of `{suffix, owner, purpose, source}` objects) to override or extend the seed map. A reputation match is a hint, not proof of ownership.

The Linux user service template in `live/egress-lens.service` assumes installation at `~/.local/share/egress-lens` with `/usr/bin/node`. Adjust WorkingDirectory and ExecStart to match your installation. Install the chosen units in ~/.config/systemd/user/ and run `systemctl --user daemon-reload` followed by `systemctl --user enable --now egress-lens.service` to start the monitor on login. Run `systemctl --user status egress-lens` to check it, `systemctl --user restart egress-lens` after settings changes, or `systemctl --user disable --now egress-lens` to stop automatic monitoring. Stop any separate dashboard instance as well.

## Review possible spam and malicious traffic

Open **Threat scan** for the latest live window or a private import. Checks run in the browser across the full snapshot, independent of search filters. Reopen the panel for a fresh report. Select a finding to inspect the source and destination. **Export** includes the evidence and coverage counts.

- **Spamhaus DROP** matches public IPv4 and IPv6 addresses against advisory ranges. **ASN-DROP** also checks the operator mapped by IPtoASN. [Spamhaus describes these lists](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) as indicators of spam and cybercrime infrastructure. Update with `npm run networks`. Lists older than 72 hours are skipped. IP allocations can change, so check the directory dates under **Networks**.
- **Direct mail traffic** identifies TCP destination port 25, commonly used for [SMTP relay](https://www.rfc-editor.org/rfc/rfc6409#section-3). A device contacting at least five distinct destinations on this port in the snapshot gets a possible bulk mail label. This is a review threshold. A legitimate mail server can trigger it. Check the device’s expected role and sending application before acting.
- The port check needs TCP metadata or the updated gateway counters. Older running collectors need a planned restart. Restore clients’ original network settings first. A missing port, short-lived connection, encrypted tunnel or different mail transport can limit coverage. The scanner cannot determine message content, infection or intent. It does not automatically block traffic or send observed destinations to a lookup service.

## Use a Linux PC as a Wi-Fi gateway

On a trusted home network, open [Egress Lens on this PC](http://127.0.0.1:8472), click **Enable gateway** and approve the desktop administrator prompt. Wait for **On**. No changes are made to the router, DHCP or other devices. Any device on this Wi-Fi can use the gateway while it is on. Reserve the PC’s current address in the router before long-term use.

1. On one device on the same Wi-Fi, record its current settings. Set only its IPv4 gateway (sometimes called Router) to the address displayed beside **On**. Keep the device’s own unique IP, subnet and DNS. If manual addressing is required, reserve its own address first.
2. Open a website on that device. Check for the device’s IP in the dashboard. Only public IPv4 traffic routed through this PC contributes to the gateway feed. IPv6, local destinations, access point client isolation, VPNs and firewall policies can limit coverage. Counts represent outbound IP bytes sampled per address pair. A sample can contain many connections. The gateway does not read payloads.
3. Before disabling, sleeping or restarting this PC, restore the device’s original gateway or automatic configuration to avoid losing internet access. Click **Disable gateway** to remove temporary rules. Closing the tab leaves sharing active. Stopping the monitor or changing Wi-Fi profiles or addresses stops the helper. Sharing does not automatically resume.

The local Linux service on port 8472 exposes this control when no file or NetFlow feed is configured. It requires NetworkManager, systemd with desktop authentication, Python 3, iproute2, nftables and iptables. Wi-Fi IPv4 forwarding must already be enabled and global IPv4 send_redirects disabled. The helper temporarily suppresses redirects on the Wi-Fi interface and installs a dedicated nftables table for same-interface source NAT and counters. For a default DROP policy, it appends scoped FORWARD exceptions after existing rules. These are removed on normal shutdown. The read-only Meshnet view cannot change sharing. To exercise routing, counters and cleanup in disposable Linux network namespaces, run `bash test/gateway-netns.sh`.

## Filter gateway traffic

Keep the monitor on port 8472 and run `npm run firewall` from another terminal as the same user. For desktop startup, install the optional [user unit](../live/egress-lens-firewall.service) alongside the monitor unit and set its working directory to your checkout. Filtering starts only after local administrator approval.

1. Open [Firewall](http://127.0.0.1:8473/) on the PC. Check the current gateway, review any saved rules, choose whether to enable DNS and select **Start firewall**. Approve the desktop prompt and wait for **Firewall on**. The separate helper creates the `ip egress_lens_filter` nftables table. No default blocklist is applied.
2. Use **Block destination** on a live gateway connection, **Block AS…** in its Network tab or **New rule**. Select one client IPv4 address or **All gateway clients**. Reserve client addresses to avoid applying a rule to a different device later. Durations are 15 minutes, 1 hour, 24 hours or until removed. Time starts when saved. A saved rule can be inactive. Check the active count after changes.
3. **IP** and **operator** rules drop forwarded IPv4 packets on this Wi-Fi link. The PC, local network and IPv6 are outside this scope. Operator rules use all corresponding IPv4 ranges from the local directory, rechecked every minute. A shared IP or operator can host unrelated services. A missing directory prevents creating operator rules. The helper accepts up to 128 rules and 65,536 intervals.
4. **Domain** rules refuse matching DNS queries including subdomains. With the DNS filter active, set the client’s only DNS server to the PC’s Wi-Fi IPv4 address. Check that ordinary sites load. The helper accepts TCP and UDP port 53 on that Wi-Fi address from local clients and relays permitted questions to the router. The router must provide DNS. Other resolvers, cached answers, encrypted DNS, VPNs and direct IP connections may bypass these rules. No TLS decryption or DNS redirection occurs.
5. **Blocked activity** keeps the last 200 grouped observations in memory. Packet and refused query counts can include retries. The log is bounded and may miss events during updates. **Unblock** removes one rule. A broader rule may still match. Rules are stored in `private/firewall.json` and bound to the gateway profile, interface and addressing. Closing a tab leaves filtering running.

**Phone access.** The [Meshnet dashboard and firewall share one pairing](#optional-nordvpn-meshnet-dashboard-on-linux). Paired browsers can view, add and remove rules for all clients. Starting and stopping the firewall and issuing or revoking access remain local PC actions.

**Stop safely.** Restore client DNS before stopping filtering, then use **Stop firewall** on the PC. Stopping the worker normally removes the filter table and DNS listener while leaving the gateway running. Filtering stops if the gateway or console shuts down or the Wi-Fi profile changes. Restore original gateway settings before shutting down the monitor. Verify connectivity after interruptions. The helper does not restart automatically.

## Add network-wide coverage

Pick one network feed below in `private/live.json` and restart the process. The file is optional and excluded from Git. With sharing off and no feed, only local TCP and cached neighbours are available. A gateway that exports pre-NAT traffic provides per-device visibility. Use `"gatewayOnly": true` to avoid counting this computer twice when it is included in the gateway feed. Starting a feed does not change router settings.

**Flow exporter**. On an authorised network with a compatible router, use [NetFlow v5](https://www.cisco.com/c/en/us/td/docs/net_mgmt/netflow_collection_engine/3-6/user/guide/format.html). The sample addresses below are placeholders. The bind address belongs to the collector computer. The exporter is the router. Set the router's export destination to that collector address and UDP port. Prefer unsampled exports with short active and inactive timeouts. Records only arrive when exported. This option adds a UDP listener on the specified private address. Restrict it to the trusted router. Source IP filtering is not authentication. NetFlow carries IPv4 metadata including IPs and layer 3 byte counts. Exporter sampling can undercount traffic. No domains or field values are supplied.

```json
{
  "netflow": { "bind": "192.168.1.25", "exporter": "192.168.1.1", "port": 2055 },
  "gatewayOnly": true,
  "expected": ["192.168.1.15,updates.example"]
}
```

**Local sensor files**. Use a rolling CSV or newline-delimited JSON export from a router or sensor. Changed files are reread every two seconds and filtered to the last 15 minutes. A complete flow record must be available. A long session may appear only after it ends. Use absolute paths, with forward slashes on Windows. Only the sensor can supply HTTP fields, domain metadata or sensitive labels.

```json
{ "logs": ["/path/to/conn.log", "/path/to/ssl.log", "/path/to/http.log"] }
```

## Router probe and feed setup

Use **Monitor settings → Router**, or run:

```sh
node router.js probe            # human summary
node router.js probe --json     # full report
```

The probe is read-only and LAN-only: it finds the default gateway from the OS route table, fetches the admin UI on ports 80, 443, 8080 and 8443 (bounded, never follows off-host redirects), reads the TLS certificate name, and sends one SSDP/UPnP search; it never uses credentials, guesses logins or invokes UPnP actions. It classifies known platforms (OpenWrt, OPNsense, pfSense, UniFi, TP-Link) and prints the steps needed to point a NetFlow v5 export at this computer (`<LAN IP>:2055`). The dashboard endpoint `GET /router` is loopback-only and cached for 60 seconds; Meshnet peers cannot call it.

Dedicated adapters can configure the export for you — dry-run by default, printing the exact script or plan; pass both `--apply --confirm` to change the router:

```sh
node router.js configure openwrt --host=192.168.0.1 --user=root            # dry-run (SSH keys/agent only)
node router.js configure openwrt --host=192.168.0.1 --user=root --apply --confirm
OPNSENSE_API_KEY=key OPNSENSE_API_SECRET=secret node router.js configure opnsense --host=192.168.0.1
OPNSENSE_API_KEY=key OPNSENSE_API_SECRET=secret node router.js configure opnsense --host=192.168.0.1 --apply --confirm
```

OpenWrt: backs up `/etc/config/softflowd`, installs softflowd if missing, writes the NetFlow v5 exporter config on `br-lan`, enables and restarts the service, and listens briefly on UDP 2055 to verify packets arrive; the exact rollback command is printed. OPNsense: uses API keys from the environment to read the NetFlow settings, add this computer as a target with version v5, save and reconfigure; it writes a backup of the previous NetFlow config to `private/` and never stores keys on disk. Consumer TP-Link routers expose no NetFlow/IPFIX export; the probe reports that and suggests running Egress Lens on an OpenWrt/Linux gateway instead. See [docs/router.md](router.md) for details and limitations.

## Inspect request payloads

The gateway records outbound IP addresses and byte counts, with a separate counter for TCP destination port 25. The TCP sampler and NetFlow source also supply metadata. None of these feeds supplies request bodies. [TLS protects application content between endpoints](https://www.rfc-editor.org/rfc/rfc8446#section-1). A VPN can also hide the destination behind a tunnel.

Select **Payloads → Import requests** and choose a HAR export containing request data, or open application logs you are authorised to inspect. The inspector reads HAR request postData, including JSON, form fields and text. It leaves out headers, cookies, URL paths, query values and responses. For CSV, JSON arrays and JSON Lines, include the usual timestamp, device and destination plus a payload, body or request_body field. HAR sizes refer to request bodies. Other logs use the byte count supplied by their source.

The Payloads view groups bodies by device and destination. Search checks the displayed text. Use **Previous** and **Next** to move between matching requests. On a narrow screen, tap the destination to open its inspector. Supported local desktop browsers also offer **Watch logs** to refresh a rolling file every 15 seconds.

**Privacy.** Browser file imports are separate from the live monitor. Bodies stay in the importing tab and are excluded from the JSON report, Meshnet feed and feedback. Reports still include devices, destinations and findings. Common secret fields are masked on a best-effort basis. Other personal or sensitive text can remain visible. Use sanitised files and **Return to live** to clear the import. Request previews are limited to 64 KiB per body and 4 MiB of rendered text per import. Binary bodies and file uploads are omitted.

## Manual snapshots

Use **Import** for a snapshot. In browsers that support the local file picker, **Watch logs** checks selected files for changes every 15 seconds while the tab is open. Choose **Stop watching** to leave the latest snapshot in place. The browser may throttle timers in background tabs. Re-select files after rotation. Use **Monitor settings → Expected hosts** to mark known destinations, then inspect each finding and its evidence. Reloading clears your imported data and expected hosts.

The CLI can rescan the same files on a timer. Each scan covers the complete contents of the files, so use a rolling export. Each --json snapshot prints on its own line.

```sh
node scan.js private/conn.log private/ssl.log private/http.log --json
node scan.js private/eve.json --watch=30 --trust=private/expected.txt
node scan.js private/router.csv
```

Use saved decisions from the live monitor with a snapshot or rolling export:

```sh
node scan.js private/conn.log private/ssl.log private/http.log --feedback=private/feedback.jsonl
node scan.js private/flows.csv --feedback=private/feedback.jsonl --export-labels > labels.jsonl
```

`--feedback` adds saved **Allow** decisions to the expected rules for that run. `--export-labels` prints one labelled flow per line for pairs with a decision (`allow` → `expected`, `flag`/`block` → `suspect`) in the format used by the evaluation harness.

## Connect a source

Use authorised, outbound flow logs from a gateway or sensor that sees the devices you want to monitor, ideally before NAT combines source addresses. A workstation cannot see other devices' traffic just by joining the same Wi-Fi. Avoid combining duplicate views of the same flows. The scanner does not probe devices, intercept connections or decrypt traffic.

- **CSV or JSON Lines** accepts the fields below. Use one row per outbound flow. The device is a local identifier or private IP. Destination is an ASCII hostname or IP, without a path. Use ISO timestamps with a timezone, Unix seconds or milliseconds. Leave bytes blank when unavailable. The optional sensitive category is a label from a trusted source such as a data loss prevention tool. Never put secret values in the label.
- **Zeek** accepts [JSON conn logs](https://docs.zeek.org/en/current/logs/conn.html) with optional [ssl](https://docs.zeek.org/en/current/logs/ssl.html) and http JSON logs. Matching uses UID and both endpoints. A name conflict falls back to the IP. Convert tab-separated logs to JSON Lines first.
- **Suricata** accepts [EVE JSON](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html) flow records and joins TLS SNI and HTTP host by flow ID and endpoints. Enable flow logging. Metadata without a matching flow is counted separately. Source-specific byte counters may cover different protocol layers.

```csv
timestamp,device,destination,bytes_out,sensitive_category
2026-12-15T08:00:00Z,Hall camera,relay.example,3200,location
2026-12-15T08:03:00Z,TV,metrics.example,810,
```

Expected hosts use exact matching. A line such as `TV,updates.example` applies to that device. A bare `updates.example` applies to all devices. Ordinary hostnames never establish third-party ownership. Rules only change the review queue, leaving telemetry and sensitive findings intact. In live mode, **Allow** decisions from the dashboard are merged into the expected list on the next monitor tick; entries in `private/live.json` still require a restart.

## Interpreting results

| Finding | Meaning |
| --- | --- |
| Labelled data | An input supplied a sensitive category, such as location, credential, personal, health, financial, email or device_id. Unknown nonempty labels display as other. |
| Sensitive field | A logged HTTP query included a populated field such as email or a value shaped like an email address. Values are discarded. Verify with the owner of the source logs. |
| Telemetry | The model score reached 60 out of 100. The score is a ranking signal. |
| Review | A destination outside your expected list appeared on a single device in this snapshot or received at least 1 MiB from one device. |
| Expected / Unclassified | Other pairs, grouped by whether your expected list matched. |

One device contacting a host can be entirely normal. In a single-device sample every host is unique to that device. Confirm ownership and vendor behaviour before treating a destination as a third party. Regular backups, time synchronisation and software updates can look like telemetry. Missing hostnames, HTTPS and sparse logs can hide important activity. A clean result cannot rule out leakage.

The logistic model in `web/model.js` fits 20 synthetic feature rows deterministically. It considers hostname terms, regular timing, repeat connections, small uploads and typical service labels. It has no measured production accuracy. Validate against representative labelled traffic before using the scores for operational decisions. Only nonzero or unknown outbound sizes and records with direct signals are retained. Flow logs assume private IPv4, shared carrier space or local IPv6 sources. Publicly addressed clients, including globally addressed IPv6 clients, require an adapted local network definition.

## Feature extraction and evaluation

`web/features.js` builds per-pair numeric features from parsed flow records — hostname terms, cadence regularity, byte statistics, sensitive-signal flags, trust and rarity, JA3 presence and more — and feeds the logistic model unchanged through `modelVector()`. `web/parse.js` retains optional `label`, `ja3`, `port` and `proto` fields when present and valid.

Measure the current telemetry score on labelled flows with the dependency-free harness:

```sh
node eval/evaluate.js --data=eval/fixtures/labelled-sample.jsonl
node eval/evaluate.js --data=labels.jsonl --json --threshold=60
```

Labelled flows are JSONL or CSV with a `label` column from `expected | benign | telemetry | sensitive | suspect`; see [eval/README.md](../eval/README.md) for the schema, pair-level gold rules and metric definitions. The harness reports confusion counts, precision, recall, F1, per-device false-positive rate, ROC-AUC, Brier score and a 10-bin calibration table. It evaluates the current model and does not train a new one; the bundled fixture is synthetic test data. Export real decisions with `--export-labels` and evaluate on held-out devices or time windows before trusting the scores operationally.

## Privacy and limits

The local dashboard binds to loopback. Other users or programs on the same machine may access the live view and local controls. Do not forward or publish this port. Core monitoring runs without packet capture or a database. The optional Meshnet and firewall services use SQLite for pairing. The live window is capped at 25,000 records and NetFlow at roughly 20,000 recent rows. The local sampler retains at most 50,000 recent counter changes. The browser processes imports in memory without uploads or external lookups. Reports contain device identifiers, destinations, times and derived evidence. Your feedback decisions stay in `private/feedback.jsonl` (mode 0600 on Unix) and the optional reputation overlay in `private/reputation.json`. Keep exports private. Only use data you are authorised to process. Use the ignored `private/` folder for local logs and avoid committing any real exports. Inputs are limited to 32 MiB combined and 200,000 records per snapshot. CSV supports quoted fields on a single line. Watch mode re-reads changed files and requires complete snapshots.

## Optional NordVPN Meshnet dashboard on Linux

Use Node.js 22.13 or newer with built-in SQLite for these optional Linux services. The user service in `live/egress-lens-mesh.service` listens on the PC’s NordVPN Meshnet address on port 8472. It forwards only approved GET and HEAD requests to the monitor. Desktop controls, router settings and review decisions stay local. The optional firewall console uses port 8473. Both listeners require a pinned Meshnet peer **and** a paired browser before serving the app or its data. The PC’s loopback dashboard remains available for recovery.

1. On the PC, start the console with `npm run firewall` if needed. From the local dashboard select **Remote access → Pair phone**. Filtering can stay off. With only the Meshnet dashboard installed, run `node live/pairing.js` from the same checkout instead.
2. On the phone, open `http://<this-computer-nord-name>:8472/` or the PC’s Meshnet IP on port 8472. Enter the eight-digit code within two minutes. Each code allows five attempts across both pages and can be used once.
3. The same browser can switch between the dashboard and firewall for **30 days from pairing**. Keep using the same host name or IP. Switching between those addresses, using private browsing or clearing cookies can prompt another login. Re-pairing the same peer replaces its previous session. Different pinned peers can pair independently.
4. **Sign out** on either page ends access to both. On the PC, **Remote access → Revoke access** or `node live/pairing.js revoke` signs out every peer and cancels pending codes. Removing a device from the pin list also prevents further access after the next refresh.

The service keeps token hashes and expiry times in `private/mesh-access.sqlite` so a service restart preserves sessions. The browser keeps a host-only HttpOnly cookie scoped to `/egress-lens/`. HTTP is intended for the encrypted Meshnet connection only. Do not forward these ports publicly or run untrusted web services on the same host. Neither a cookie nor a Meshnet IP alone grants access.

The service rechecks the local NordVPN client and its nordlynx address every 30 seconds. It only allows own-account devices with incoming access and a public-key fingerprint in the private, machine-specific `private/mesh-peers.json` list. This file holds a JSON array of lowercase SHA-256 hashes of the trimmed public key strings from the NordVPN client. It stays outside Git. Missing configuration or an unavailable Meshnet interface disables the listener. Devices added later require explicit enrolment. Removing a fingerprint takes effect on the next refresh.

Check with `systemctl --user status egress-lens-mesh.service`. To disable remote access while keeping the local dashboard, run `systemctl --user disable --now egress-lens-mesh.service`.
