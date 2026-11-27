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
