# Architecture

```
Attacker / clients ─► :8080 SHIELD (reverse proxy, Bun)
                        ├─ rules engine + ML scorer
                        ├─ block list (app level, optional nftables set on Linux)
                        ├─ response cache + under-attack mode
                        └─► backends :9001 / :9002 (round-robin, health-checked)
SHIELD ─► SQLite (requests, blocks, incidents, features, model_versions, settings)
Dashboard + API + SSE on :8000 (separate port, stays reachable during an attack)
ml/ (Python via uv) reads features from SQLite, trains, writes model.json, shield hot-reloads it
```

## Tech stack
| Layer | Choice | Why |
|---|---|---|
| Runtime | Bun (JavaScript, ESM) | one runtime for proxy, API, tests, bundling; fast on a Raspberry Pi |
| Database | `bun:sqlite`, WAL mode, versioned migrations | no server to run, durable, queryable logs |
| Dashboard | plain HTML/CSS/JS modules, SSE, vendored globe.gl | works offline on a LAN, no build step |
| ML | online logistic model in JS, offline retrain in Python via uv | model keeps evolving without a restart |
| Kernel blocking | nftables (Linux only, optional) | real packet drops on the Pi |

## Detection signals (problem statement mapping)
1. Single IP / IP range volume: per-IP and per-/24 windows
2. Shared behavioural profile: user-agent + path-concentration fingerprint
3. Single endpoint surge: per-path rate vs EWMA baseline
4. Odd or periodic patterns: autocorrelation of the request-rate series
   (plus: machine-regular timing across many hosts, `regular_botnet`)
5. Extra: slowloris / slow POST, connection floods, ML anomaly score

## Response ladder
throttle (429) → block with escalating TTL → under-attack mode (cached GETs, soft limits)
→ automatic unblock and automatic exit when traffic is calm. Each incident stores
time-to-detect and recovery time.
