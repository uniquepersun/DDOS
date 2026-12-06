# Put the shield in front of your site

For anyone who owns a website on **Vercel, Cloudflare (Pages or a proxied origin), Netlify, GitHub Pages or their own server** and wants to try the shield. Two ways: the 2-minute trial (no DNS change) and the real setup (your domain points at the shield).

You need three things: the shield's public name (`<app>.fly.dev`), the operator's dashboard token, and your site's **origin URL** (below).

```sh
fly proxy 8000:8000 -a <app>               # leave running: the control API is not public
export SHIELD_TOKEN=<dashboard token>
export SHIELD_TARGET=<app>.fly.dev
```

## From the dashboard (no command line)
Open the dashboard (`fly proxy 8000:8000 -a <app>`, then <http://localhost:8000>). In **Protected sites**, type your domain and your site's address (the origin) and press **Protect**; the shield checks the origin and tells you the one DNS step left. **No domain?** press "use the shield's own address" and your site is served at `https://<app>.fly.dev` immediately. The first change asks for the dashboard token. **Remove** stops protecting a site. The dashboard stays private on purpose: do not expose port 8000.

A ready-made test site for Vercel is in [`examples/vercel-site`](../examples/vercel-site) (`vercel deploy --prod`); its `/api/whoami` shows what the origin receives from the shield.

## Option A: 2-minute trial, no DNS
Register the shield's own hostname as the site. Opening `https://<app>.fly.dev` then shows your site, filtered by the shield.
```sh
bun scripts/site.js add <app>.fly.dev https://your-project.vercel.app
bun scripts/site.js check <app>.fly.dev
```
Open `https://<app>.fly.dev` and the dashboard (<http://localhost:8000>): requests, blocks and per-site counters appear live. Remove it with `bun scripts/site.js remove <app>.fly.dev`.

## Option B: your own domain
1. `bun scripts/site.js add www.example.com https://your-project.vercel.app`
2. `fly certs add www.example.com -a <app>` and create the DNS records it prints (subdomain: `CNAME www -> <app>.fly.dev`; bare domain: the `A`/`AAAA` records Fly shows).
3. `bun scripts/site.js check www.example.com`
4. Roll back at any moment: point DNS back, then `bun scripts/site.js remove www.example.com`.

## What to use as the origin
| Your site is on | Origin URL | Watch out for |
|---|---|---|
| **Vercel** (the origin only sees the shield's address in `X-Forwarded-For`: Vercel replaces it; keep real-visitor logic at the shield) | the project's `https://<project>.vercel.app` production URL | Turn **Deployment Protection** off for production, or the shield receives Vercel's login page (and still counts it as "up"). Vercel's own docs discourage a proxy in front of Vercel; use it for the demo, keep Vercel's firewall on |
| **Cloudflare Pages / Workers** | `https://<project>.pages.dev` or the `workers.dev` URL | Do not point the origin at the same hostname you are protecting if it is a Cloudflare-proxied record (a loop). Keep the shielded hostname **DNS-only (grey cloud)** so the shield sees real client addresses |
| **Site behind Cloudflare with its own server** | the server's own address (`https://203.0.113.10` or an unproxied `origin.example.com`) | Same: grey cloud for the shielded name. Private addresses (10.x, 192.168.x) are refused by design |
| **Netlify / GitHub Pages / any host** | the platform URL (`*.netlify.app`, `user.github.io`) | none |
| **Your own server (nginx, Apache, Node)** | `https://your-server` or `http://ip:port` | Lock it down (below) |

## Lock the origin so nobody can skip the shield
The shield adds the header `X-Shield-Secret: <ORIGIN_SECRET>` to every request it forwards (it also removes any such header a visitor sends).
- **Own server (nginx):** `if ($http_x_shield_secret != "<value>") { return 403; }`
- **Vercel / Cloudflare:** the platform URL stays reachable by anyone who knows it. Check the header in a Vercel Middleware or a Cloudflare Worker/WAF rule, and keep the platform URL unpublished.
Get the value with `fly ssh console -a <app> -C "printenv ORIGIN_SECRET"` (or set your own: `fly secrets set ORIGIN_SECRET=...`).

## What your site sees and what it keeps
- Your response headers (CSP, HSTS, CORS, ETag, cookies) pass through unchanged; a redirect to the origin's own address is rewritten to the public name.
- The origin receives the real visitor in `X-Forwarded-For` and `X-Real-IP`, and the public name in `X-Forwarded-Host`. Other client-supplied identity headers (`CF-Connecting-IP`, `True-Client-IP`, `Forwarded`) are stripped, so your app cannot be tricked by them.
- Not supported: WebSockets, streaming/SSE, request bodies over 1 MB, responses over 10 MB, chunked uploads. Keep those on a separate hostname. More: [onboarding](onboarding.md).

## Alerts
Set a Slack or Discord webhook and the shield posts when an attack starts, ends (with detection and recovery time) and on anomalies:
```sh
fly secrets set ALERT_WEBHOOK_URL=https://hooks.slack.com/services/... -a <app>
curl -X POST -H "x-token: $SHIELD_TOKEN" http://localhost:8000/api/alerts/test    # sends a test message
```

## Trying it safely
Test only sites you own or have permission to test, with your own instance of the shield. Method and measured results: [evaluation](evaluation.md).
