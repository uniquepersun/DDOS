# Two shield nodes (failover)

One shield node is a single point of failure. Two nodes fix that: either can serve any registered site, and they keep each other informed.

## What is shared
Every few seconds (`PEER_SYNC_MS`) each node pulls its peers' state over `GET /api/sync` and merges it:
- **Sites:** the site list, last write wins, removals included. Register a site on either node; the other learns it. Origins are validated again on arrival, so a peer cannot push an internal address.
- **Blocks:** a block raised on one node is adopted by the other until it expires, so an attacker blocked on node A is refused by node B too.
- **Operator unblocks:** releasing a host on one node releases it on the other and is not undone by the next sync.

Not shared: each client's recent request counts. An attacker split evenly across both nodes is seen at half strength by each, so thresholds effectively double for a perfectly balanced attack. Blocks catch it as soon as either node crosses a threshold.

## Configure
On each node set `PEERS` to the other node's dashboard/API address and the same `DASHBOARD_TOKEN`:
```sh
# node A                                      # node B
PEERS=http://10.0.0.12:8000                   PEERS=http://10.0.0.11:8000
DASHBOARD_TOKEN=<same secret on both>
```
Keep port 8000 on the private network. `/api/stats` shows `peers: { seen, lastSync, errors }`.

## Failover
- **LAN or Raspberry Pis:** a floating address with keepalived. `deploy/keepalived.conf.example` makes the node whose `/__shield/healthz` still answers hold the address; the other takes over in a few seconds.
- **Fly.io:** two machines in the app (`fly scale count 2`). Fly's proxy only sends traffic to machines whose health check passes, and the machines find each other through `<app>.internal` (already set in `fly.toml`). Each machine has its own volume.
- **DNS:** two A records for the shield address work as a crude alternative (clients retry the other address); a floating address or a platform proxy is faster.

## Tested
With two local nodes: a site added on A appeared on B; a client blocked on A was refused on B; killing A left B serving; restarting A restored its blocks from B; an unblock on A reached B. The same flows are covered by `tests/peers.test.js`. Not tested: a real keepalived failover, and Fly machines.
