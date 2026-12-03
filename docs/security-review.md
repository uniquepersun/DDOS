# Security review: red team report and what was done

An external red/blue team report (in-process attack scenarios against the detector, ML scorer and rule helpers, plus a review of the proxy and dashboard API) found 16 evasion scenarios and nine weaknesses. Each was checked against the code. Status below; regression tests are in `tests/`.

| # | Finding | Verdict | Status |
|---|---|---|---|
| 1 | Online "calm" labelling could be poisoned by a path-spraying client, collapsing an obvious burst's score (0.80 to 0.22) | Confirmed | **Fixed.** Only clearly low-rate clients are sampled as normal; every online step now pulls the weights toward the hand-set prior. With the pull removed, 20,000 poisoned labels drop a burst's score to about 0.06; with it, the score stays above 0.8 (test). The trainer now reports precision/recall at the shield's real threshold (0.8) |
| 2 | Dashboard data readable by anyone who can reach port 8000; weak default control check | Confirmed | **Fixed.** Reads need a private/loopback caller or the token; the raw request log and exact thresholds need the control header and token; `/api/allow` answers only the local TLS helper. Binding is still `0.0.0.0` by default (the LAN dashboard needs it): set `DASHBOARD_HOST=127.0.0.1` or firewall the port in production |
| 3 | `X-Forwarded-For` spoofing, loopback bypass, CIDR `TRUSTED_PROXIES` broken | Confirmed | **Fixed.** With `TRUSTED_PROXIES` set, only those peers (CIDRs allowed) may name a client; a loopback or invalid value from a header is refused; `::ffff:` spellings are normalised everywhere. Demo mode (`TRUST_XFF=1` with no proxy list) still trusts every caller by design |
| 4 | Model hot-reload remembered a failed read and never retried | Confirmed | **Fixed.** The file's timestamp is stored only after a good load; the trainer writes atomically |
| 5 | Low-rate distributed botnets (7 to 14 requests per host) evade every rule, even during an attack; fingerprint fragile | Confirmed | **Mostly fixed.** Very wide same-fingerprint groups are judged on 5 requests per host; a confirmed surge page is rationed per client while under attack; the fingerprint uses which core headers are present (an extra junk header no longer splits a botnet); the profile rule accepts up to 20 % decoy paths. A botnet that varies its user-agent and languages and stays below every volume threshold is still not caught |
| 6 | IPv4-mapped IPv6 subnet bypass; per-host floor lets 60 hosts x 4 requests through | Confirmed | **Fixed** (mapped addresses normalised, IPv6 grouped by /64, wide shallow subnet floods caught) |
| 7 | Attack mode ended while requests were still throttled; unbounded maps and sockets | Confirmed | **Fixed** for the recovery clock and a new global connection cap (`MAX_OPEN_CONNS`). `strikes` and `slowHits` were already bounded by decay; the `blocks` map has no size cap (accepted: every entry represents a client that exceeded a real limit) |
| 8 | Baseline eviction order, rotating `Host` headers, `/__shield/healthz` outside detection | Partly | **Fixed:** baselines evict the least recently seen path; unknown hosts share one "(unknown)" bucket so they cannot create per-host state. **Accepted:** the health endpoint is deliberately answered before detection (it is cheap and load balancers must always reach it) |
| 9 | DNS-rebinding window between the origin check and the fetch | Confirmed | **Accepted risk, documented.** Origins are re-validated on every 2 s health probe, so a rebinding flip is detected within seconds; closing the window fully needs connecting to a pinned address, which does not work cleanly with HTTPS origins |

Also found and fixed during the work: the `periodic_spike` rule raised a false alert whenever traffic simply started (a step up from idle). It now requires at least three distinct bursts.

## Not changed
- **Slowloris at one stalled connection every 15 s:** each one holds a socket for 4 s only; the cost to the server is negligible.
- **Evasion by an attacker who stays under every threshold:** by definition indistinguishable from heavy legitimate use at this layer; the volume and surge rules still bound it.
- **Socket tests in the reviewer's sandbox:** 31 loopback tests could not run there; they run in the normal suite (`bun test`, 102 tests).
