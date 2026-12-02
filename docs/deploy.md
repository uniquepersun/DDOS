# Deploying on a Raspberry Pi (Linux)

## Quick path
```sh
git clone <repo> && cd <repo>
sudo bash deploy/install-pi.sh     # installs Bun, nftables, the services and a random dashboard token
bash deploy/pi-check.sh            # PASS/FAIL checklist
```
Then edit `/etc/shield.env` (see `deploy/shield.env.example`) and `sudo systemctl restart shield`. The manual steps below show what the script does.

## Manual steps

```sh
curl -fsSL https://bun.sh/install | BUN_INSTALL=/usr/local bash      # bun at /usr/local/bin/bun
sudo apt install nftables
sudo useradd -r -m shield
sudo git clone <repo> /opt/ddos && sudo mkdir -p /opt/ddos/data && sudo chown -R shield /opt/ddos/data
sudo cp /opt/ddos/deploy/shield.env.example /etc/shield.env
sudo cp /opt/ddos/deploy/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now backend@9001 backend@9002 shield
```

- Site: `http://<pi>/` (shield), dashboard: `http://<pi>:8000/`. Keep :8000 on the LAN only.
- `TRUST_XFF` now defaults to 0 (X-Forwarded-For is client-controlled). Behind your own reverse proxy set `TRUST_XFF=1` and list it in `TRUSTED_PROXIES`.
- Set `DASHBOARD_TOKEN` in `/etc/shield.env`; unblock/reset then need it (the page asks once). Loopback addresses are never blocked.
- Kernel blocking (`NFT=1`) needs `nft` and the service's CAP_NET_ADMIN; set it to 0 to stay app-level only.
- Logs: `journalctl -u shield -f`. Offline model retrain: `uv run --project ml ml/train.py` (shield hot-reloads `data/model.json`).
- Upgrade: `git pull && sudo systemctl restart shield`. Systemd restarts the shield if it crashes; open incidents are closed on start.

## Shared source addresses (NAT, load balancer, one-laptop demo)
Connection caps and blocks are per source address. If many real users share one (office NAT, a load balancer in front,
or all simulated clients coming from one laptop), raise `MAX_CONNS_PER_IP` (default 40) or add that address to `ALLOWLIST`.
In a local soak test, 150 concurrent clients from 127.0.0.1 were all refused as a connection flood; 30 concurrent clients ran clean.

## Keep the backends behind the shield
Backends bind to all interfaces by default, so anyone who can reach them directly bypasses the shield. On each backend host allow only the shield:
```sh
sudo nft add table inet backend
sudo nft add chain inet backend input '{ type filter hook input priority 0; policy accept; }'
sudo nft add rule inet backend input tcp dport '{ 9001, 9002 }' ip saddr != <shield-ip> drop
```
(or bind the backends to a private interface). Terminate TLS in front of the shield.

## High availability
Run a second shield node and put a floating IP or load balancer in front; have it poll `GET /__shield/healthz` (200 while a backend is up, 503 otherwise). Each node keeps its own blocks.
