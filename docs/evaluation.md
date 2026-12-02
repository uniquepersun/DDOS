# Evaluation

**Method.** Everything below was measured on one development machine (Apple silicon laptop, Bun 1.3.14) with traffic simulated on the loopback interface; client identities were simulated with `TRUST_XFF=1`. These are not internet measurements and not Raspberry Pi measurements. Re-run on the target hardware before quoting numbers as final (`bun scripts/report.js` builds a report from the live database).

**Scenario mix per round** (~34 s): 19 legitimate clients (12 browsers with think time, 3 steady API clients, 1 crawler, 3 login forms) for the whole round, plus for 14 s: one single-source flood, one low-and-slow bot below the rate limit, a 25-host botnet with one fingerprint, a 20-host surge on one page with varied user agents, and an 8-host flood inside one /24.

| Metric | Result |
|---|---|
| Attackers blocked per round | all 55 simulated attacker hosts (30 `ml_anomaly`, 25 `botnet_profile`, 20 `regular_botnet` in the combined runs) |
| Legitimate clients blocked | 0 of 19 in every recorded run |
| Legitimate requests failed | none, apart from connection resets at the instant a simulation window ended |
| Time to detect (first suspicious request to first block) | 0.16 s to 0.32 s in the recorded incidents |
| Time to recover (last rule trigger to normal mode, closed incident) | 10 s, which is `CALM_MS`; blocks expire on their own |
| Moderate flood at normal volume, varied user agents (previously undetected) | all 60 hosts blocked by `regular_botnet` |

**Component costs** (micro-benchmarks, in-process): detector decision about 0.1 to 0.2 microseconds per request; 20,000 hosts blocked in one tick in about 0.12 s; per-second housekeeping 4 ms at 10,000 tracked sources and 80 ms at 100,000 (estimated 4x on a Raspberry Pi 4); request log writer about 0.7 million rows/s to a file database. 

**Throughput** (`k6`, `scripts/loadtest/capacity.js`, same laptop as the shield and the demo backends, detection limits lifted because all virtual users share one address, unique URLs so nothing is cached, backend search takes about 10 ms by design):

| Target | Requests served | Failed | p95 latency | Notes |
|---|---|---|---|---|
| 600 req/s direct to a backend | 15,299 | 0 | 10.7 ms | baseline |
| 600 req/s through the shield | 15,299 | 0 | 12.2 ms | about 1.6 ms added at p95 |
| 2,000 req/s through the shield | 50,980 | 0 | 11.5 ms | |
| 4,000 req/s through the shield (15 s sustained) | 101,296 | 0 | 15.6 ms | ceiling not reached; the load generator shares the machine and the machine was busy with other work (load average about 6) |

On a Raspberry Pi 4 expect several times less; measure it with the same script.

**Known weaknesses found by testing and fixed:** a malformed request could mark healthy backends as down; per-user responses could be served from the shared cache; oversized bodies were silently truncated; unbounded dashboard query parameters could exhaust memory; spoofed `X-Forwarded-For` could frame a victim or bypass limits (now ignored by default).

**Known weaknesses remaining:** an attacker who adds random delay and varies headers, and stays under every volume threshold, is not caught by the timing and profile rules (volume, surge and learned scores still apply). A flood at normal volume with human-like timing is indistinguishable from a flash crowd at this layer. Labels for the ML model come from the shield's own rules.
