#!/usr/bin/env bash
# Post-install checklist for a shield host. Prints PASS/FAIL per item; run on the Pi:  bash deploy/pi-check.sh
ok() { printf 'PASS  %s\n' "$1"; }; bad() { printf 'FAIL  %s\n' "$1"; FAILED=1; }
FAILED=0
for u in backend@9001 backend@9002 shield; do systemctl is-active --quiet "$u" && ok "service $u running" || bad "service $u not running (journalctl -u $u)"; done
curl -fsS --max-time 3 http://127.0.0.1:8080/__shield/healthz | grep -q '"status":"ok"' && ok "shield health endpoint" || bad "shield health endpoint"
curl -fsS --max-time 3 -o /dev/null http://127.0.0.1:8000/api/stats && ok "dashboard API" || bad "dashboard API"
curl -fsS --max-time 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/ | grep -q 200 && ok "site served through the shield" || bad "site not served through the shield"
if grep -q '^NFT=1' /etc/shield.env 2>/dev/null; then
  nft list set inet shield blocked >/dev/null 2>&1 && ok "nftables set 'blocked' exists" || bad "nftables set missing (is NFT=1 set and CAP_NET_ADMIN granted?)"
else echo "SKIP  nftables (NFT=1 not set)"; fi
grep -q '^TRUST_XFF=1' /etc/shield.env 2>/dev/null && bad "TRUST_XFF=1 in production lets anyone fake their address" || ok "TRUST_XFF is off"
grep -q '^DASHBOARD_TOKEN=change-me' /etc/shield.env 2>/dev/null && bad "DASHBOARD_TOKEN is still the placeholder" || ok "DASHBOARD_TOKEN changed"
ss -ltn 2>/dev/null | grep -q ':9001 .*0.0.0.0' && echo "WARN  backend 9001 listens on all interfaces: firewall it so only the shield reaches it (docs/deploy.md)"
exit $FAILED
