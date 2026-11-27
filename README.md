# DDoS Protection System for Cloud

AP course project (SAG / DRDO problem statement #102): a cloud-style architecture plus tools that
automatically detect and recover from DDoS attacks against a hosted website.

Status: work in progress.

## Run
```
bun backend/server.js 9001 & bun backend/server.js 9002 &   # the protected site
bun shield/src/index.js                                      # shield :8080, dashboard :8000 (X-Forwarded-For ignored)
TRUST_XFF=1 bun shield/src/index.js                          # one-laptop demo only: lets test clients pretend to have different addresses
bun test
uv run --project ml ml/train.py                              # optional offline retrain; shield hot-reloads data/model.json
NFT=1 sudo bun shield/src/index.js                           # optional kernel-level blocking (Linux only)
```

## Tuning and troubleshooting
| Symptom | Knob |
|---|---|
| Real users get blocked | raise `IP_LIMIT` or `ML_THRESHOLD` (0.8 -> 0.9), or `ALLOWLIST` their address |
| A monitoring fleet is blocked as `regular_botnet` | `ALLOWLIST` those hosts, or raise `REGULAR_MIN_IPS` (default 8) / lower `REGULAR_MAX_CV` |
| Many users share one address (NAT, load balancer) | raise `MAX_CONNS_PER_IP`, allowlist the address |
| Attack not caught | lower `IP_LIMIT` / `FP_MIN_REQS` / `SURGE_MIN`; retrain with `uv run --project ml ml/train.py` |
| Dashboard buttons answer 403 | they only work from private networks; set `DASHBOARD_TOKEN` to use them remotely (the page asks once) |
| Disk growing | `RETENTION_HOURS` (default 24) controls how long request rows are kept |

Report for the write-up: `bun scripts/report.js` builds `docs/report.html` from the live database (detection time, recovery time, blocks by rule, model versions).
