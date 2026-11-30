# Architecture

## Prototype (what is in this repository)

```mermaid
flowchart LR
  C[Clients and attackers] -->|HTTP :8080| S
  subgraph S[Shield: one Bun process]
    P[Raw-TCP reverse proxy<br/>parse, timeouts, per-IP connection cap] --> D[Detector<br/>rules + ML score]
    D -->|allow| K[Cache, request coalescing,<br/>in-flight cap]
    D -->|block 403 / limit 429| X[(Reject cheaply)]
    K --> LB[Round-robin load balancer<br/>health checks, failover, stale-serve]
  end
  LB --> B1[Backend :9001]
  LB --> B2[Backend :9002]
  D <--> DB[(SQLite WAL<br/>requests, blocks, incidents,<br/>features, model_versions, settings)]
  D -.->|batched, optional| NFT[nftables set<br/>kernel drops]
  O[Operator] -->|:8000 dashboard, JSON API, SSE| API[Dashboard server]
  API --- D
  ML[ml/train.py<br/>offline retrain] -->|model.json hot reload| D
  DB --> ML
```

The dashboard runs on its own port so it stays reachable while the site is under attack.

## Reference cloud architecture (the design this prototype is one tier of)

```mermaid
flowchart TB
  U[Users] --> E[Upstream scrubbing / CDN / ISP blackhole<br/>absorbs L3-L4 volumetric floods]
  E --> V[Floating IP or load balancer<br/>polls /__shield/healthz]
  V --> SA[Shield node A]
  V --> SB[Shield node B]
  SA --> POOL[Autoscaled backend pool<br/>accepts traffic only from shield addresses]
  SB --> POOL
  POOL --> DBS[(Application database)]
  SA -. blocks, model .-> SH[(Shared state: SQLite per node today,<br/>replicated store in production)]
  SB -.-> SH
```

What is built and what is design only is stated plainly in the [threat model](threat-model.md).

## Multi-site mode
The shield can protect many websites at once. Each registered site maps a host name to one or more origin servers (`bun scripts/site.js add`, or the control API); requests are routed by their `Host` header, each site has its own response cache and traffic baselines, and per-site request and block counts are shown on the dashboard. Unregistered hosts get a 404, so the shield is not an open proxy, and origins that resolve to private addresses are refused. Hosting and onboarding: [hosting](hosting.md), [onboarding](onboarding.md).

## Tech stack
| Layer | Choice | Why |
|---|---|---|
| Runtime | Bun (JavaScript, ESM) | one runtime for proxy, API and tests; no build step |
| Database | `bun:sqlite`, WAL, versioned migrations | no server to run, durable, queryable logs |
| Dashboard | plain HTML/CSS/JS, SSE, vendored globe.gl | works offline on a LAN, no build step |
| ML | online logistic model in JS, offline retrain in Python (stdlib only, via uv) | model keeps evolving without a restart |
| Kernel blocking | nftables, optional (Linux) | packets dropped before they reach the process |

## Detection rules
All thresholds are environment variables; see [configuration](configuration.md).

| Rule | Signal (problem statement item) | Fires when | Response |
|---|---|---|---|
| `ip_rate` | volume from one IP (1) | more than `IP_LIMIT` requests in `WINDOW_MS` | block |
| `subnet_rate` | volume from an IP range (1) | a /24 sends more than `SUBNET_LIMIT` with at least 3 hosts | block those hosts |
| `botnet_profile` | shared behavioural profile (2) | at least `FP_MIN_IPS` hosts with the same browser fingerprint (UA, Accept-Language, Accept, header count) send at least `FP_MIN_REQS` mostly to one URL | block the group |
| `regular_botnet` | shared profile / timing (2) | at least `REGULAR_MIN_IPS` hosts each hit one page at machine-regular intervals (gap variation below `REGULAR_MAX_CV`) | block the group |
| `endpoint_surge` | surge on one endpoint (3) | a path exceeds `max(SURGE_MIN, SURGE_FACTOR x its learned baseline)` from at least 3 hosts | under-attack mode, alert, heavy hitters recorded as training examples |
| `periodic_spike` | periodic spikes (4) | autocorrelation finds a repeating burst, on a 2-minute series (lags up to 60 s) and on a 1-hour series (lags up to 20 minutes, covers "every 10 minutes") | incident and alert |
| `odd_hour_spike` | spikes at odd hours (4) | rate above `max(ODD_HOUR_MIN_RPS, ODD_HOUR_FACTOR x the learned rate for this hour of day)` | incident and alert |
| `global_surge` | total volume (1) | total rate above `GLOBAL_RPS` | under-attack mode |
| `slowloris`, `slow_post` | slow connections (5) | at least 3 stalled header or body transfers from one source in 30 s | block |
| `conn_flood` | connection flood (5) | more than `MAX_CONNS_PER_IP` simultaneous connections | block and drop |
| `ml_anomaly` | learned anomaly (5) | score above `ML_THRESHOLD` with at least `ML_MIN_REQS` requests | block |

Malformed input (bad method, control characters, duplicate or non-numeric `Content-Length`, chunked bodies, oversized heads or bodies) is rejected with 400, 405, 413, 431 or 501 and never reaches a backend.

## Response ladder and recovery
1. **Allow** normal traffic. Cacheable GETs (5 s fresh, 60 s stale while under attack or when every backend is down) skip the backend; identical misses share one backend call; in-flight backend calls are capped (503 when full).
2. **Limit (429)** per-IP soft limit (`SOFT_LIMIT`) while the site is in under-attack mode.
3. **Block (403)** with a time-to-live of `BLOCK_TTL_MS`, doubling for each repeat offence up to `MAX_BLOCK_TTL_MS`; strikes decay after `STRIKE_DECAY_MS` of quiet. Optionally also dropped by nftables.
4. **Under-attack mode** starts on several simultaneous offenders, a surge or a global rate spike.
5. **Automatic recovery:** when no rule has fired for `CALM_MS` the mode returns to normal and the incident is closed with its time-to-detect and recovery time. Blocks expire on their own. Operators can unblock a host from the dashboard, which also teaches the model that pattern was legitimate.
6. **Backend failure:** health checks every 2 s, failover within the request, stale cache when all backends are down.

## Learning
The online model scores each source on four features (request rate against the limit, share of requests to one URL, repetitiveness, burstiness). It starts from a hand-set prior and learns from rule verdicts, from surge heavy hitters, from calm clients (as the normal class) and from operator corrections. `ml/train.py` refits offline on a held-out split, pulled toward the prior so rare attack labels cannot erase slower-bot detection, and the shield hot-reloads the result. Labels come from the shield's own rules, so reported accuracy measures agreement with those verdicts, not independent ground truth.
