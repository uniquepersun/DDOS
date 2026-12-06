# DDoS Protection System for Cloud

Course project for SAG / DRDO problem statement #102: a cloud-style architecture plus tools that **detect** DDoS attacks on a hosted website, **protect** it, and **recover** automatically with minimal downtime.

![Dashboard after a simulated attack: 55 hosts blocked, mode back to normal](docs/dashboard.png)

A reverse-proxy **shield** (Bun/JavaScript) sits in front of the site. It judges every request with twelve detection rules and a learned anomaly score, blocks or limits offenders, keeps the site up with caching and backend failover, leaves attack mode by itself when traffic calms, and records every incident with its time-to-detect and recovery time. A live dashboard shows it all.

## Quick start
Prerequisites: [Bun](https://bun.sh) 1.3 or newer. Optional: `uv` (Python) to retrain the model, Linux with `nft` for kernel-level blocking.

```sh
bun run backend:1 &  bun run backend:2 &     # the protected demo site (:9001, :9002)
bun run start                                 # shield on :8080, dashboard on :8000
```
Open the site at <http://localhost:8080> and the dashboard at <http://localhost:8000>. `bun test` runs the test suite (about 70 tests, all servers use random ports).

To try detection on one laptop, start the shield with `bun run demo` (`TRUST_XFF=1`) so test clients can present different source addresses; never use that setting in production. Use a load tool such as `k6`, `locust` or `wrk` against your own instance.

## What it detects
| Problem statement sign | Rules |
|---|---|
| Volume from one IP or range | `ip_rate`, `subnet_rate`, `conn_flood`, `global_surge` |
| Shared behavioural profile | `botnet_profile` (browser fingerprint), `regular_botnet` (machine-regular timing) |
| Surge on one endpoint | `endpoint_surge` (learned per-path baseline) |
| Odd-hour and periodic spikes | `odd_hour_spike` (per-hour baseline), `periodic_spike` (autocorrelation, up to 20-minute periods) |
| Other signs | `slowloris`, `slow_post`, malformed requests, `ml_anomaly` |

Details, thresholds and responses: [docs/architecture.md](docs/architecture.md).

## Protect any site
The shield can front any number of websites: register a domain and its origin, point DNS at the shield, done.
```sh
bun scripts/site.js add www.example.com https://origin.example.com
bun scripts/site.js check www.example.com
```
**Trying it on a Vercel, Cloudflare or own-server site (no DNS change needed): [docs/protect-your-site.md](docs/protect-your-site.md).** Hosting options and what they cost: [docs/hosting.md](docs/hosting.md) (Fly.io recommended, one command: `scripts/fly-deploy.sh <app-name>`, a VPS with Docker Compose also works, Vercel does not fit). Step-by-step onboarding and the compatibility limits: [docs/onboarding.md](docs/onboarding.md). Deploy files: `Dockerfile`, `fly.toml`, `docker-compose.yml`, `Caddyfile`.

## Documentation
- [Architecture](docs/architecture.md): prototype and reference cloud design, rule table, response ladder
- [Threat model](docs/threat-model.md): each assumption, what is built, designed or out of scope, limitations
- [Security review](docs/security-review.md): the red team findings and their status
- [Evaluation](docs/evaluation.md): method, measured detection and recovery, known weaknesses
- [Configuration](docs/configuration.md): every environment variable (generated from the code)
- [Protect your site](docs/protect-your-site.md): the guide for a site owner (Vercel, Cloudflare, own server), alerts
- [Operating the shield](docs/operations.md): status, manual block, trusted addresses, path and country rules, incident reports
- [Hosting the shield](docs/hosting.md) and [onboarding a site](docs/onboarding.md)
- [Deployment on a Raspberry Pi](docs/deploy.md): systemd units, nftables, backend lockdown, high availability
- [Problem statement](docs/problem-statement.md)

## How it learns
An online logistic model scores each source from four request-pattern features. It learns from rule verdicts, from the heaviest clients of a confirmed surge, from calm clients, and from operator corrections (unblocking a host teaches it that pattern was fine). `bun run train` (needs `uv`) refits it offline on a held-out split and the shield hot-reloads the result. Labels come from the shield's own rules, so reported accuracy measures agreement with those verdicts.

## Tuning and troubleshooting
| Symptom | Knob |
|---|---|
| Real users get blocked | raise `IP_LIMIT` or `ML_THRESHOLD`, or `ALLOWLIST` their address |
| A monitoring fleet is blocked as `regular_botnet` | `ALLOWLIST` those hosts, or raise `REGULAR_MIN_IPS` / lower `REGULAR_MAX_CV` |
| Many users share one address (NAT, load balancer) | raise `MAX_CONNS_PER_IP`, allowlist the address |
| Attack not caught | lower `IP_LIMIT` / `FP_MIN_REQS` / `SURGE_MIN`; retrain |
| Dashboard buttons answer 403 | set `DASHBOARD_TOKEN` and enter it when the page asks, or use a private network address |
| Disk growing | `RETENTION_HOURS` (default 24) |

`bun run report` builds `docs/report.html` (detection and recovery numbers) from the live database.

## Repository map
`shield/src` proxy, detector, rules, ML scorer, API, firewall, database · `dashboard` live UI · `backend` demo site · `ml` offline trainer · `deploy` systemd units · `scripts` report and docs generators · `tests` unit, edge-case and end-to-end tests.

## Limitations
Host-level protection cannot stop a flood that saturates the network link (that needs upstream scrubbing or a CDN). Two nodes share sites and blocks, but per-client counters and learned baselines stay per node. Results so far come from simulated traffic on one machine. See the [threat model](docs/threat-model.md).
