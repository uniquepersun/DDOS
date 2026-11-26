# DDoS Protection System for Cloud

AP course project (SAG / DRDO problem statement #102): a cloud-style architecture plus tools that
automatically detect and recover from DDoS attacks against a hosted website.

Status: work in progress.

## Run
```
bun backend/server.js 9001 & bun backend/server.js 9002 &   # the protected site
bun shield/src/index.js                                      # shield :8080, dashboard :8000
bun test
uv run --project ml ml/train.py                              # optional offline retrain; shield hot-reloads data/model.json
NFT=1 sudo bun shield/src/index.js                           # optional kernel-level blocking (Linux only)
```
