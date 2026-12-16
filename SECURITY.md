# Security

Please [report vulnerabilities privately](https://github.com/zweck/egress-lens/security/advisories/new). Include the affected commit, operating system, Node.js version, expected behaviour and a minimal reproduction with fictional data. Keep credentials, packet captures, live traffic logs and private addresses out of public issues.

## Deployment boundaries

- Run the monitor as an ordinary user. Leave the dashboard bound to loopback. There is no web login.
- Treat files under `private/`, screenshots and exported reports as sensitive. On Windows, control access through the folder's security permissions.
- The optional Meshnet bridge gives approved devices read access to live metadata. Sharing is a separate Linux feature that requires administrator approval and temporarily changes forwarding and NAT rules.
- Review the [router integration notes](docs/router.md) before using a router adapter. Use a trusted management network and verify the target device.
- Imported text can contain private data even after masking. Use sanitised files. Review labels and risk indicators before acting on them.
- The optional Linux firewall console trusts local processes on loopback. Use it only on a trusted single-user PC. Never publish ports 8472 or 8473. Meshnet sessions on 8473 require both a pinned peer and pairing. Paired devices can change rules for all clients. Use **Revoke access** if a device is lost.
- Enable the DNS filter only on trusted Wi-Fi. It listens on the PC’s Wi-Fi address for requests from that subnet and forwards allowed queries to the router. Restore clients’ DNS before stopping the worker.
