# Router probe (read-only)

Egress Lens can inspect the default gateway's admin interfaces to tell you which router platform
it is and whether the router can export NetFlow to this computer. The probe is strictly read-only:

- No router settings are changed.
- No credentials are sent, and no credential guessing or default-password attempts happen.
- No UPnP SOAP actions are invoked.
- Only the gateway itself and private/LAN addresses are contacted.
- Nothing is sent anywhere else; results are not stored or uploaded.

## What it does

1. **Finds the default gateway**
   - Linux: `/proc/net/route` (destination `00000000`, `RTF_GATEWAY`, little-endian gateway).
   - macOS: `route -n get default`.
   - Windows: PowerShell `Get-NetRoute -DestinationPrefix '0.0.0.0/0'` (lowest metric).
   - Only private IPv4 addresses are accepted (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
     `169.254.0.0/16`, `100.64.0.0/10`, etc.). Public addresses and loopback are rejected.
2. **Picks the collector address** — this computer's IPv4 on the same subnet as the gateway.
   NetFlow exports are expected on UDP port `2055` (NetFlow v5).
3. **Probes the admin UI** — HTTP GET `/` on ports 80, 443, 8080 and 8443 (2.5 s timeout each,
   parallel). Response bodies are read up to 64 KiB and only `<title>` plus the `Server` /
   `X-Powered-By` headers and (for HTTPS) the peer certificate's sanitised `certCN` / `certIssuer`
   common names (max 120 chars each) are used. For 3xx redirects and `<meta http-equiv="refresh">`
   targets, up to two **same-host** hops (same gateway host, port and scheme) are followed so the
   real admin page is fingerprinted; off-host `Location` values are only recorded, never fetched,
   and the `Location` header is still recorded. TLS certificate verification is relaxed only for
   the private gateway address (home routers almost always use self-signed certificates).
4. **SSDP/UPnP description (optional)** — one UDP `M-SEARCH` (`ST: ssdp:all`, `MX: 1`) to
   `239.255.255.250:1900`, collecting replies for up to 2 s. Each `LOCATION` description is fetched
   only if its host is the gateway or a private address, bounded to 64 KiB / 2 s, and parsed for
   `friendlyName`, `manufacturer`, `modelName`, `modelNumber` and `deviceType`. The socket is closed
   in all cases.
5. **Classifies the platform** — from page titles, headers, UPnP description and TLS certificate CN:

   | Platform | Detection markers |
   | --- | --- |
   | `openwrt` | `LuCI` / `OpenWrt` in title or body, `luci-static`, `uhttpd` server header |
   | `opnsense` | `OPNsense` in title, body or headers |
   | `pfsense` | `pfSense` in title, body or headers |
   | `unifi` | `UniFi`, `Ubiquiti` or `UBNT` |
   | `tplink` | `tplinkwifi.net` (cert/body), `tp-link`, `archer`, `deco`, `tl-` |
   | `generic` | at least one admin UI port reachable, no known marker |
   | `unknown` | nothing reachable |

6. **Suggests a NetFlow v5 feed** (`kind: 'netflow-v5'`) with a `configurable` mode, an `adapter`
   field for automation, step-by-step instructions naming `<collector>:2055`, and (for OpenWrt /
   OPNsense) a `command` line showing the exact `router.js configure` dry-run:

   | Platform | configurable | adapter | Notes |
   | --- | --- | --- | --- |
   | OpenWrt | `ssh` | `openwrt` | Install `softflowd`, export NetFlow v5 to the collector |
   | OPNsense | `api` | `opnsense` | Reporting → NetFlow → Settings |
   | pfSense | `manual` | `pfsense` | Firewall → Packet Flow Data (Plus 24.03+) or `softflowd` recipe |
   | UniFi | `manual` | `null` | Check admin UI for NetFlow/IPFIX export |
   | TP-Link | `none` | `null` | Consumer TP-Link routers have no NetFlow/IPFIX export |
   | generic | `manual` | `null` | Check admin UI; otherwise run Egress Lens on the gateway |
   | unknown | `none` | `null` | No admin UI reached |

## CLI

```sh
node router.js probe              # human-readable summary
node router.js probe --json       # one JSON object
node router.js probe --gateway=192.168.0.1
node router.js configure openwrt --host=<gw> --user=<user> [--interface=br-lan] \
    [--collector=<ip>] [--ssh-port=22] [--port=2055] [--apply --confirm] [--json]
node router.js configure opnsense --host=<gw> [--port=443] [--scheme=https] \
    [--interfaces=lan,wan] [--collector=<ip>] [--json] [--apply --confirm]
node router.js configure pfsense|unifi|tplink|generic
node router.js --help
```

`configure` is a **dry run by default**: it prints the exact script/plan and makes no router
changes. `--apply` requires `--confirm`; without it the CLI exits `1` before any spawn or network
access. Unknown adapters/options exit `1` with a clear message. `--json` prints one JSON object
(never secrets). The probe exits `2` when no gateway is found or the probe fails (message on
stderr, no stack). The whole probe is bounded to roughly 8 seconds.

## Feed adapters

`live/router-adapters.js` contains pure planners plus apply functions for the two adapter-backed
platforms. Node-only, zero dependencies. **Secrets are never passed as CLI flags and never
printed, stored or logged.**

### OpenWrt (SSH + softflowd)

```sh
node router.js configure openwrt --host=192.168.0.1 --user=root \
    --collector=192.168.0.20 --json            # dry run: prints the script, spawns nothing
node router.js configure openwrt --host=192.168.0.1 --user=root \
    --collector=192.168.0.20 --apply --confirm # applies over SSH, then verifies NetFlow
```

- Validates the gateway and collector as private IPv4 (never loopback), the SSH user
  (`/^[a-z_][a-z0-9_-]{0,31}$/i`), interface (`/^[a-z0-9._-]{1,32}$/i`) and ports (1–65535).
- Runs `ssh -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new -p <sshPort>
  <user>@<host> 'sh -s'` with the script on **stdin** (`shell: false`, no shell interpolation,
  30 s timeout). **Key/agent authentication only** — no password prompts (`BatchMode=yes` refuses
  them). Failures return the truncated stderr tail and the rollback instruction.
- The script backs up an existing `/etc/config/softflowd` to
  `/etc/config/softflowd.egress-bak.<timestamp>`, installs `softflowd` via `opkg` if missing,
  writes the UCI config (`config softflowd`: `enabled '1'`, `interface`, `host_port
  '<collector>:<port>'`, `export_version '5'`, `max_flows '8192'`, `tracking_level 'full'`),
  enables and restarts the service, and prints the exact rollback line.
- Rollback: restore `/etc/config/softflowd.egress-bak.<ts>` over `/etc/config/softflowd` (or
  remove the file if it did not exist before) and run `/etc/init.d/softflowd restart`.
- Verification: listens for a UDP NetFlow v5 packet from the gateway on the configured port
  (default 2055) for up to 10 s. If the port is already bound (`EADDRINUSE`), `verified: null` is
  returned with a note. Exit code is `0` even when `verified: false`; the CLI clearly reports
  `verified: false` and the rollback line.

### OPNsense (REST API)

```sh
export OPNSENSE_API_KEY=...      # API key (HTTP Basic username)
export OPNSENSE_API_SECRET=...   # API secret (HTTP Basic password)
node router.js configure opnsense --host=192.168.0.1 --collector=192.168.0.20 --json
node router.js configure opnsense --host=192.168.0.1 --collector=192.168.0.20 --apply --confirm
```

- Credentials come only from the environment variables `OPNSENSE_API_KEY` /
  `OPNSENSE_API_SECRET`; missing either is a clear error for both dry-run (which needs to read the
  config) and apply. TLS allows a self-signed certificate only because the host is the private
  gateway; scheme defaults to `https`, port to `443`.
- Endpoints (OPNsense core Diagnostics/NetflowController):
  - `GET /api/diagnostics/netflow/getconfig` — full `netflow` model (`capture`: interfaces,
    egress_only, version, targets; `collect.enable`; timeouts). Targets may be a comma string or an
    array; numeric strings are coerced. The JSON is `{netflow: {...}}`.
  - `GET /api/interfaces/overview/export` — only requested when `capture.interfaces` is empty and
    `--interfaces` was not given; identifiers are used (loopback excluded). If still empty the
    command fails with a message to pass `--interfaces=lan,wan`.
  - `POST /api/diagnostics/netflow/setconfig` — `application/x-www-form-urlencoded` nested fields
    (`netflow[capture][version]=v5`, `netflow[capture][targets][]=...`, ...) carrying the full
    model back with only the intended changes: `capture.version = 'v5'`, `capture.targets` =
    existing targets + `<collector>:2055` (deduped, order preserved), interfaces unchanged or
    supplied, other fields kept as read. `{result: 'saved'}` is required; validation failures are
    reported with their keys.
  - `POST /api/diagnostics/netflow/reconfigure` — empty body, expects `{status: 'ok'}`.
- Dry run performs GETs only and returns `{adapter, changes: {version, targetsBefore,
  targetsAfter, interfaces}, current, apply: false}`. Apply first writes a backup of the previous
  NetFlow model to `private/router-backup-opnsense-<host>.json` (Unix directory `0700`, file `0600`), then
  performs `setconfig` and `reconfigure`, and returns `{ok: true, backupPath, verified,
  rollbackHint}`. Rollback: post the backed-up model back to `setconfig` and call `reconfigure`.
- HTTP non-2xx errors include the status and truncated body; the Authorization header and env
  values are never included in errors or output. Verification uses the same UDP NetFlow v5 check
  as OpenWrt (port 2055); exit code is `0` with `verified: false` and the rollback hint if nothing
  arrives.

### Other platforms

`router.js configure pfsense|unifi|tplink|generic` prints the probe's manual steps (or "no
automatic adapter") and exits `1`; it makes no writes and starts no network activity.

## HTTP endpoint

`GET /router` on the local dashboard returns the same report as JSON. It requires the same headers
as `/live` (`X-Egress-Lens: 1`, allowed `Host`, same-origin/none `Sec-Fetch-Site`); other methods
return `405` and missing headers `403`. Results are cached for 60 seconds with single-flight so
concurrent requests share one probe. Probe errors return `502` with `{"error": "..."}`; an absent
gateway returns `503`. The endpoint is **not** exposed through the Meshnet bridge.

In the dashboard, the **Router** button in the live bar runs the probe and renders the gateway,
platform/confidence/evidence, admin UI ports (including `certCN` on HTTPS lines when present),
UPnP devices, collector address, feed steps and the `configure` command line when the feed has one.

## Privacy

The probe sends only: an HTTP GET `/` to the gateway on the four ports above (with
`User-Agent: EgressLens-router-probe`), and (unless skipped) one SSDP M-SEARCH datagram plus
description fetches to private addresses. It never sends credentials, never writes to the router,
never forwards a redirect to an outside host, and keeps no history. Sensitive values are not
stored.

## Limitations

- Consumer routers often have no NetFlow/IPFIX export at all; ISP-supplied routers vary widely and
  may lock down their admin UI. The probe reports what it observes and does not imply coverage.
  TP-Link consumer routers are detected (`tplinkwifi.net` cert, `tp-link`/`archer`/`deco`/`tl-`
  markers) and reported as having no NetFlow/IPFIX export.
- A generic or unknown result still lets you check the admin UI manually; it does not mean the
  router is unusable as a feed source.
- The OpenWrt adapter targets the upstream `softflowd` package layout; custom firmware with a
  different config schema or no `opkg` may need manual setup. Only key/agent SSH auth works (no
  password prompts).
- The OPNsense adapter was built against upstream OPNsense core
  (`Diagnostics/NetflowController`); API keys need the scope required to read/write NetFlow
  settings. Verification only proves a NetFlow v5 packet arrived from the gateway within 10 s —
  it does not prove every flow is captured.
- SSDP/UPnP may be disabled on the router; a missing response is normal.
