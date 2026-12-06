#!/usr/bin/env bash
# One-command Fly.io deploy of the shield (safe to re-run). Usage: scripts/fly-deploy.sh <app-name> [region]   e.g. scripts/fly-deploy.sh my-shield-abhay bom
# Budget: ONE 256 MB machine + one 1 GB volume (~$2.34/month) and a 40 GB/month egress cap (BUDGET_EGRESS_GB in fly.toml); the shield stops itself at the cap.
# Needs: flyctl, logged in (`fly auth login`). Prints the dashboard token ONCE when it creates it; keep it.
set -euo pipefail
APP="${1:?usage: scripts/fly-deploy.sh <app-name> [region]}"
REGION="${2:-sin}"
cd "$(dirname "$0")/.."
fly auth whoami >/dev/null 2>&1 || { echo "Not logged in: run 'fly auth login' first."; exit 1; }

# the app name appears in fly.toml (app = ..., PEERS = ...): rewrite both so the two machines find each other
OLD="$(sed -n 's/^app = "\(.*\)".*/\1/p' fly.toml)"
if [ "$OLD" != "$APP" ]; then
  sed -i.bak "s/$OLD/$APP/g; s/^primary_region = \"[a-z0-9]*\"/primary_region = \"$REGION\"/" fly.toml && rm -f fly.toml.bak
  echo "fly.toml now uses app '$APP' in region '$REGION' (commit it)."
fi

fly apps list 2>/dev/null | awk '{print $1}' | grep -qx "$APP" || fly apps create "$APP"
VOLS="$(fly volumes list -a "$APP" 2>/dev/null | grep -c shield_data || true)"
[ "$VOLS" -ge 1 ] || fly volumes create shield_data --size 1 --region "$REGION" -a "$APP" -y

SECRETS="$(fly secrets list -a "$APP" 2>/dev/null || true)"
if ! grep -q DASHBOARD_TOKEN <<<"$SECRETS"; then
  TOKEN="$(openssl rand -hex 24)"
  # the budget guard needs a token that can stop this app's machine, and nothing else
  fly secrets set -a "$APP" DASHBOARD_TOKEN="$TOKEN" ORIGIN_SECRET="$(openssl rand -hex 24)" FLY_API_TOKEN="$(fly tokens create deploy -a "$APP" -x 8760h -n budget-guard | tail -1)" ${ALERT_WEBHOOK_URL:+ALERT_WEBHOOK_URL="$ALERT_WEBHOOK_URL"} --stage
  echo; echo "DASHBOARD_TOKEN (shown once, store it): $TOKEN"; echo
fi

fly deploy -a "$APP" --ha=false

cat <<MSG

Shield is live: https://$APP.fly.dev   (health: https://$APP.fly.dev/__shield/healthz)
Next:
  fly proxy 8000:8000 -a $APP                     # in another terminal; dashboard at http://localhost:8000
  export SHIELD_TOKEN=<token>  SHIELD_TARGET=$APP.fly.dev
  bun scripts/site.js add $APP.fly.dev https://your-site.example   # protect a site with no DNS change
See docs/protect-your-site.md
MSG
