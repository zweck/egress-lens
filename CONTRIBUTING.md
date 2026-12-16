# Contributing to Egress Lens

Start with a small, reproducible case. Use fictional hostnames under `.example`, synthetic device labels and documentation address ranges. Please keep live logs, personal screenshots, account details and generated directories out of commits and issue reports.

1. Install Node.js 22 or newer and clone the repository.
2. Run `node server.js` and open [the dashboard](http://127.0.0.1:8472/).
3. Make a focused change and add regression coverage under `test/`.
4. Run `npm test` and `git diff --check`. Include the operating systems tested in your pull request.

The dashboard, CLI and tests use Node.js built-ins. IP directory generation is optional and uses the Python standard library. CI runs the test suite on Linux, macOS and Windows. The separate Linux integration test, `bash test/gateway-netns.sh`, needs user and network namespaces, iproute2, iptables, nftables, Python 3 and ping. It creates isolated virtual devices.

The browser UI lives in `web/`, collection and integrations in `live/`, and model evaluation in `eval/`. Keep body previews out of server snapshots, reports and feedback. A new dashboard action must preserve loopback checks and the read-only Meshnet boundary.

Report potential vulnerabilities through the [security policy](SECURITY.md). Contributions are accepted under the [project license](LICENSE).
