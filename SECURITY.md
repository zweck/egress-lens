# Security

Please [report vulnerabilities privately](https://github.com/zweck/egress-lens/security/advisories/new). Include the affected commit, operating system, Node.js version, expected behaviour and a minimal reproduction with fictional data. Keep credentials, packet captures, live traffic logs and private addresses out of public issues.

## Deployment boundaries

- Run the monitor as an ordinary user. Leave the dashboard bound to loopback. The local loopback UI trusts processes on this PC.
- Treat files under `private/`, screenshots and exported reports as sensitive. On Windows, control access through the folder's security permissions.
- The optional Meshnet bridge gives paired browsers on approved devices read access to live metadata. Sharing is a separate Linux feature that requires administrator approval and temporarily changes forwarding and NAT rules.
- Review the [router integration notes](docs/router.md) before using a router adapter. Use a trusted management network and verify the target device.
- Imported text can contain private data even after masking. Use sanitised files. Review labels and risk indicators before acting on them.
- The optional Linux firewall console trusts local processes on loopback. Use it only on a trusted single-user PC. Never publish ports 8472 or 8473. Meshnet access on both ports requires a pinned peer and one browser pairing, valid for 30 days. HTTP cookies can be shared across ports. Only run trusted services on this Meshnet host. Paired devices can change rules for all clients. Use **Revoke access** if a device is lost.
- Enable the DNS filter only on trusted Wi-Fi. It listens on the PC’s Wi-Fi address for requests from that subnet and forwards allowed queries to the router. Restore clients’ DNS before stopping the worker.
