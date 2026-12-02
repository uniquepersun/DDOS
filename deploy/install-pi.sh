#!/usr/bin/env bash
# Installs the shield and two demo backends as systemd services on a Raspberry Pi (or any Debian/Ubuntu machine). Run as root from the repo:
#   sudo bash deploy/install-pi.sh            then edit /etc/shield.env and:  sudo systemctl restart shield
# Safe to run again (it updates the code and keeps /etc/shield.env and the data directory).
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"
DEST=/opt/ddos

apt-get update -qq && apt-get install -y -qq curl unzip nftables >/dev/null
if ! command -v bun >/dev/null && [ ! -x /usr/local/bin/bun ]; then
  curl -fsSL https://bun.sh/install | BUN_INSTALL=/usr/local bash
fi
id shield >/dev/null 2>&1 || useradd -r -m -s /usr/sbin/nologin shield
mkdir -p "$DEST/data"
cp -r "$SRC/shield" "$SRC/dashboard" "$SRC/backend" "$SRC/ml" "$SRC/scripts" "$SRC/package.json" "$DEST/"
chown -R shield "$DEST/data"

if [ ! -f /etc/shield.env ]; then
  install -m 640 -o root -g shield "$SRC/deploy/shield.env.example" /etc/shield.env
  sed -i "s/^DASHBOARD_TOKEN=.*/DASHBOARD_TOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')/" /etc/shield.env
  echo "created /etc/shield.env with a random DASHBOARD_TOKEN"
fi
cp "$SRC"/deploy/*.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now backend@9001 backend@9002 shield
sleep 3
echo
echo "shield:    $(curl -fsS http://127.0.0.1:8080/__shield/healthz || echo 'NOT ANSWERING (journalctl -u shield)')"
echo "dashboard: http://$(hostname -I | awk '{print $1}'):8000  (token in /etc/shield.env)"
echo "check:     bash $SRC/deploy/pi-check.sh"
