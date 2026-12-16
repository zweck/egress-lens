# Destination reputation map

`web/reputation.js` holds a small hand-curated map of well-known destination hostname
suffixes, their owner, and a coarse purpose. `web/reputation.js` matches a hostname against it and
against an optional private overlay. A match is a hint about who operates a domain and what it is
typically for. It is not proof of ownership, and it never changes a finding or blocks traffic.

## Purposes

| Purpose | Typical use |
| --- | --- |
| `telemetry` | Crash reporting, diagnostics, usage or product telemetry |
| `analytics` | Product/metrics analytics, tag managers, session analytics |
| `ads` | Advertising delivery, measurement and attribution |
| `update` | Operating-system, browser, package and firmware updates |
| `time` | NTP and other clock synchronisation |
| `dns` | Resolver, DoH/DoT endpoints and DNS providers |
| `cdn` | Static assets, media delivery and edge caches |
| `backup` | Online backup and file synchronisation |
| `cloud` | Hosted compute, storage, identity, APIs and SaaS platforms |
| `security` | Certificate authorities, OCSP/CRL and security services |
| `media` | Streaming, social media, audio and video content |
| `messaging` | Chat, email delivery and notification services |
| `vpn` | VPN and remote-access networks |
| `other` | General vendor sites and services that do not fit the above |

## Entry schema

Each entry in `web/reputation.js` has exactly these fields:

```js
{ suffix: "google-analytics.com", owner: "Google", purpose: "analytics",
  source: "https://policies.google.com/privacy" }
```

- `suffix`: lowercase hostname suffix, no scheme, path, port or wildcard, no leading/trailing dot.
  Suffixes are unique.
- `owner`: the organisation that operates the domain.
- `purpose`: one of the strings in the table above (`PURPOSES` in `web/reputation.js`).
- `source`: a real, checkable URL — normally the vendor's own privacy policy, terms or help page
  that names the domain or service. Sources are checked when entries are added or edited.

`validateEntries(entries, limit)` normalises and checks every entry, drops malformed entries and
duplicate suffixes, and caps the result (1000 by default). The seed map and the private overlay
both pass through it. `lookup()` never throws on invalid input.

## Matching rules

- Compare case-insensitively; a trailing root dot is ignored.
- A host matches when `host === suffix` or `host.endsWith("." + suffix)`. The boundary must be a
  dot, so `notgoogle-analytics.com` does not match `google-analytics.com`.
- The longest matching suffix wins (`time.google.com` beats `google.com`).
- IP literals and hosts without a dot return `null`.
- Overlay entries win on a tie (same suffix or equal length); a longer seed suffix still beats a
  shorter overlay entry.

## Private overlay

Add local entries in `private/reputation.json` as a JSON array using the same schema:

```json
[
  {
    "suffix": "metrics.office.example",
    "owner": "Office IT",
    "purpose": "telemetry",
    "source": "https://intranet.office.example/privacy"
  }
]
```

The monitor reads this file at startup, validates it with `validateEntries`, ignores malformed or
missing files, and limits the overlay to 1000 entries. The overlay is exposed as
`reputation` in the live state and passed to the dashboard's `lookup(host, extra)`. It stays
outside Git with the rest of `private/`.

## Sourcing and verification rules

- Only include destinations you can attribute to a real owner from the owner's own documentation.
- Prefer the vendor's privacy policy, trust centre, help centre or product documentation URL.
- Do not invent hostnames, owners or URLs, and do not copy a third-party licensed dataset.
- Use lowercase suffixes of domains that actually serve or receive traffic. Avoid wildcard-like
  generic entries that would mislabel a broad family of hosts.
- When editing an entry, confirm the source page still exists and still mentions the service.

## Privacy note

The map ships with the application and is not fetched from the network. Lookups happen locally in
the browser and in the monitor. The private overlay stays in `private/` and is never uploaded.
Reputation labels describe the domain operator in general terms; they do not reveal traffic
content and should not be treated as a verdict about any specific connection.
