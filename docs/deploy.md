# Deploying on a Raspberry Pi (Linux)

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
- `TRUST_XFF=0` is essential in production: otherwise anyone can spoof their source address.
- Kernel blocking (`NFT=1`) needs `nft` and the service's CAP_NET_ADMIN; set it to 0 to stay app-level only.
- Logs: `journalctl -u shield -f`. Offline model retrain: `uv run --project ml ml/train.py` (shield hot-reloads `data/model.json`).
- Upgrade: `git pull && sudo systemctl restart shield`. Systemd restarts the shield if it crashes; open incidents are closed on start.

## Shared source addresses (NAT, load balancer, one-laptop demo)
Connection caps and blocks are per source address. If many real users share one (office NAT, a load balancer in front,
or all simulated clients coming from one laptop), raise `MAX_CONNS_PER_IP` (default 40) or add that address to `ALLOWLIST`.
In a local soak test, 150 concurrent clients from 127.0.0.1 were all refused as a connection flood; 30 concurrent clients ran clean.
