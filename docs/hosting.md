# Hosting the shield

## Verdict
**Fly.io** for the hosted service, a **plain VPS with Docker Compose + Caddy** when you want kernel-level blocking or the cheapest box. **Not Vercel.**

| | Fly.io | VPS (Hetzner, DigitalOcean, ...) + Caddy | Vercel |
|---|---|---|---|
| Runs a long-lived Bun process with in-memory state | yes (Machines are VMs) | yes | no: functions are short-lived, with a read-only filesystem and only ephemeral `/tmp` |
| Persistent disk for SQLite | yes (Volumes) | yes | no |
| Real client address | `Fly-Client-IP` header (set `CLIENT_IP_HEADER`) | Caddy's `X-Forwarded-For` | n/a |
| TLS for customer domains | `fly certs add <domain>` per domain (Let's Encrypt) | automatic, on demand, gated by the shield's `/api/allow` | n/a |
| Public addresses | shared IPv4 + IPv6 free, dedicated IPv4 $2/month | one static IPv4 | n/a |
| Kernel-level blocking (nftables) | not set up or tested here (software blocking only) | yes (`NFT=1`) | no |
| Effort | `fly deploy` | `docker compose up -d` | impossible for this design |

Why not Vercel: the shield is a stateful proxy (per-client windows, learned baselines, a SQLite file, a dashboard stream). Vercel's functions have a read-only filesystem and no persistent process, and Vercel's own documentation advises against putting a reverse proxy in front of a Vercel project. Vercel is a fine place for a *protected site*, not for the protector.

Facts above come from the Fly.io and Vercel documentation (custom domains and certificates, request headers, services and pricing, `fly.toml` reference, Vercel Functions limits). Prices and limits change: check [fly.io/pricing](https://fly.io/pricing) before committing. A single `shared-cpu-1x` 512 MB machine plus a 1 GB volume is a few dollars a month at the time of writing.

## Requirements
- **Runtime:** Bun 1.3 or newer (the container image `oven/bun:1` provides it). No other dependencies.
- **Size:** 512 MB RAM minimum, 1 GB recommended once many sites are registered; one core (the shield is single-threaded); 1 GB disk for SQLite and logs.
- **Network:** inbound 80 and 443 (Fly or Caddy terminate TLS and forward plain HTTP to the shield on 8080); outbound to your customers' origins. Keep the dashboard port (8000) off the public internet.
- **State:** each machine keeps its own SQLite file. Two machines stay in step through peer sync (sites, blocks, unblocks; see [high availability](high-availability.md)). Per-client request counts and learned baselines are per machine.
- **Secrets:** `DASHBOARD_TOKEN` (protects the control API) and, optionally, `ORIGIN_SECRET`.

## Cost and the budget guard (Fly.io)
Fly has **no hard spending limit**: its Free plan gives $5 of usage a month, and above $5 the whole month is billed from the first cent. So the shield enforces its own cap. Prices from Fly's resource pricing page (check it before relying on them):

| Item | Price | This setup |
|---|---|---|
| Machine `shared-cpu-1x`, 256 MB | $2.19/month | 1 machine (the shield uses about 50 MB) |
| Volume | $0.15/GB/month | 1 GB |
| Outbound data | $0.02/GB US/EU, $0.04/GB Singapore, $0.12/GB India | Singapore |
| Shared IPv4, IPv6, first 10 certificates | free | |

Fixed cost is about **$2.34/month**. `BUDGET_EGRESS_GB=40` allows at most ~$1.60 of egress, so the worst case stays under **$4.80**. The shield counts every byte it sends (saved on the volume, per UTC month). At the cap it answers `503` to everything and stops its own machine through the Fly API (`FLY_API_TOKEN`, an app-scoped deploy token the deploy script creates); `auto_start_machines = false` keeps it stopped. To resume: raise `BUDGET_EGRESS_GB` (`fly secrets`/`fly.toml`) or wait for the next month, then `fly machine start -a <app>`. Limits: it counts response bodies and headers, not TLS overhead (keep a few percent of margin), and a second machine would need its own budget (so this setup runs one; see [high availability](high-availability.md) for two).

## Deploy on Fly.io
```sh
fly launch --no-deploy --copy-config      # uses the fly.toml in this repo; choose a unique app name
fly volumes create shield_data --size 1
fly secrets set DASHBOARD_TOKEN=$(openssl rand -hex 24) ORIGIN_SECRET=$(openssl rand -hex 24)
fly deploy --ha=false                     # one machine (a second one doubles the cost)
```
The dashboard and control API are not public. Reach them with `fly proxy 8000:8000` and open <http://localhost:8000>; the onboarding CLI uses the same tunnel (see [onboarding](onboarding.md)).

Notes: Let's Encrypt allows only a limited number of certificates per registered domain per week (50 at the time of writing), which matters if you onboard many subdomains of one domain at once. Fly volumes are tied to one machine and one region.

## Deploy on a VPS
```sh
git clone <repo> && cd <repo>
DASHBOARD_TOKEN=$(openssl rand -hex 24) docker compose up -d
```
Caddy requests a certificate for a domain the first time it is visited, and only if the shield's `/api/allow?domain=` says the domain is registered. For kernel-level blocking, run the shield directly under systemd instead (see [deploy](deploy.md)).

## What a hosted shield cannot do
It filters at the HTTP layer. A flood that saturates the machine's network link is not stopped by software on that machine; that needs the hosting provider's network protection or a CDN in front. Say so to customers.
