# Egress Lens

[![Tests](https://github.com/zweck/egress-lens/actions/workflows/test.yml/badge.svg)](https://github.com/zweck/egress-lens/actions/workflows/test.yml)
[![License 0BSD](https://img.shields.io/badge/license-0BSD-202020)](LICENSE)
[![Node 22 or newer](https://img.shields.io/badge/Node.js-22%2B-38734a)](https://nodejs.org/)

**See which destinations your devices contact, how much they send, and what deserves a closer look.** Egress Lens runs a local dashboard and a command-line analyser on Windows, macOS and Linux. The core application uses only Node.js built-ins.

![Traffic dashboard showing a fictional photo sync and its outbound activity](docs/images/traffic.png)

*All screenshots use synthetic records, fictional devices and reserved example domains.*

## Quick start

Install [Node.js 22 or later](https://nodejs.org/). Run these commands in Terminal, PowerShell or Command Prompt.

```sh
git clone https://github.com/zweck/egress-lens.git
cd egress-lens
node server.js
```

Open **[127.0.0.1:8472](http://127.0.0.1:8472/)** in a browser on the same computer. Leave the terminal open. Press **Ctrl+C** to stop. You can also [download the ZIP](https://github.com/zweck/egress-lens/archive/refs/heads/main.zip), extract it and run `node server.js` inside the project folder.

The first view shows this computer’s recently observed TCP connections. If it looks empty, load a few pages while the monitor runs. For a reproducible first look, choose **Import** and open the included [synthetic traffic log](eval/fixtures/labelled-sample.jsonl).

### Platform support

| System | Local monitoring | Requirements |
| --- | --- | --- |
| Windows | Established TCP connections and cached neighbours | Windows PowerShell with the NetTCPIP module |
| macOS | Established TCP connections and cached neighbours | Built-in `netstat` and `arp` |
| Linux | Established TCP connections, outbound byte counts and cached neighbours | `ss` and `ip` from iproute2 |

On Windows and macOS, a dash in the **Sent** column means the local reader has no byte count. Imported logs and NetFlow feeds can provide sizes on every platform. The optional Wi-Fi gateway and NordVPN Meshnet bridge currently require Linux.

## Explore the dashboard

- **Traffic** groups records by device and destination. Pause the view, sort by bytes sent, or open a connection to see its timing and the evidence behind a finding.
- **Threat scan** checks the current snapshot for Spamhaus IP and operator listings, direct mail traffic and possible bulk sending. Select a finding to inspect the device and evidence. [Coverage and limits](docs/guide.md#review-possible-spam-and-malicious-traffic)
- **Networks** groups observed IPs by network operator. Inspect the address range, ASN, registration country, applicable cloud region and available advisory matches.
- **Payloads** shows request bodies from HAR files or application logs that include them. Common secret fields are masked, but sensitive values can remain. Bodies stay in the importing tab and are excluded from report exports.
- **Devices** distinguishes sources with observed traffic from neighbours seen only in the local cache. Select a source to filter the connection list.

<table>
  <tr>
    <td width="74%"><img src="docs/images/payloads.png" alt="A fictional JSON request with the access token masked"></td>
    <td width="26%"><img src="docs/images/devices.png" alt="Device inventory in a phone-sized browser"></td>
  </tr>
</table>

## Add offline IP analysis

Install [Python 3.9 or newer](https://www.python.org/downloads/) and run the following from the project folder.

```sh
npm run networks
```

Reload the dashboard. This optional command downloads public directories from IPtoASN, AWS, Google Cloud and Spamhaus. Address matching happens locally. The builder never sends observed destinations to those providers. Run it again to refresh the data. Linux users can enable the [daily update timer](docs/guide.md#ip-analysis).

A network operator can host many unrelated services. Its registration country may differ from the server location. The dashboard marks DROP data older than 72 hours as outdated. An absent match provides no guarantee of safety.

## Monitor more than one device

The default monitor can only see local sockets. To inspect other devices you administer, [connect a NetFlow v5 exporter or rolling log feed](docs/guide.md#add-network-wide-coverage), or [set up the Linux Wi-Fi gateway](docs/guide.md#use-a-linux-pc-as-a-wi-fi-gateway). Changing the gateway affects connectivity. Restore client settings before disabling sharing.

### Optional Linux gateway firewall

With the Wi-Fi gateway running, launch `npm run firewall` in a second terminal. Open [Firewall on this PC](http://127.0.0.1:8473/) and approve **Start firewall**. Block a public IPv4 address, a network operator or a domain and its subdomains for one client or all gateway clients. Select a duration or keep the rule until removed. The DNS filter requires client configuration.

**Phone access** uses [one 30-day pairing](docs/guide.md#optional-nordvpn-meshnet-dashboard-on-linux) for both the Meshnet dashboard and firewall. On the PC, choose **Remote access → Pair phone**. Sign out from either page or revoke all browsers on the PC. Optional Meshnet and firewall services require Node.js 22.13 or newer with built-in SQLite.

[Setup and rollback](docs/guide.md#filter-gateway-traffic) · Review shared addresses before blocking them.

![Gateway firewall with synthetic rules and blocked activity](docs/images/firewall.png)

## Command line

```sh
node scan.js eval/fixtures/labelled-sample.jsonl --json
node scan.js --help
npm test
```

The scanner accepts CSV, JSON Lines, Zeek JSON logs and Suricata EVE. The [user guide](docs/guide.md) covers input fields, watch mode, alert thresholds and reporting.

## Privacy and limits

The dashboard listens on loopback by default. Keep it private. Other users and programs on the same machine may be able to read its data. Only monitor networks you have permission to inspect.

Socket sampling can miss short connections, UDP and traffic inside tunnels. Egress Lens does not decrypt HTTPS. Scores help prioritise review. **Allow**, **Flag** and **Mark suspect** save labels without adding firewall rules. Exports can include device identifiers and destinations.

[User guide](docs/guide.md) · [Router integrations](docs/router.md) · [Feedback](docs/feedback.md) · [Evaluation](eval/README.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## Recreate Egress Lens

Use the [standalone build prompt](docs/build-prompt.md) to implement Egress Lens in a fresh workspace. It includes the product requirements, platform boundaries, example data and acceptance tests.

## License

[Zero-Clause BSD (0BSD)](LICENSE). You may use, modify and distribute the software for any purpose without an attribution requirement. Optional third-party datasets remain subject to their [respective terms](docs/guide.md#ip-analysis).
