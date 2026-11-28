# Onboarding a site

Any website that is reachable over HTTP(S) can be put behind the shield. Nothing changes on the site itself except (recommended) a lock that refuses traffic that does not come through the shield.

## What you need
- The shield running ([hosting](hosting.md)) and its control API reachable: locally `http://127.0.0.1:8000`, on Fly `fly proxy 8000:8000`.
- The site's **domain** (for example `www.example.com`) and its **origin**: the real server address (`https://origin.example.com` or `https://203.0.113.10`).
- Access to the domain's DNS settings.

```sh
export SHIELD_API=http://127.0.0.1:8000     # the tunnel
export SHIELD_TOKEN=<your DASHBOARD_TOKEN>
export SHIELD_TARGET=my-ddos-shield.fly.dev # the shield's public hostname, for exact DNS instructions
```

## Steps
1. **Register the site**
   ```sh
   bun scripts/site.js add www.example.com https://origin.example.com
   ```
   Several origins can be listed; requests are spread over them and fail over. The shield refuses origins that resolve to private or internal addresses (so a registered site cannot aim it at your internal network) and re-checks this continuously.
2. **Get a certificate** (HTTPS)
   - Fly: `fly certs add www.example.com`, then create the DNS records Fly prints (it shows what is required).
   - VPS with Caddy: nothing to do; the certificate is issued on the first request.
3. **Point DNS at the shield**: for a subdomain, `CNAME www.example.com -> my-ddos-shield.fly.dev`. For the bare domain (`example.com`), CNAME is not allowed, so use the `A` and `AAAA` records your host shows. Lower the TTL beforehand so you can switch back fast.
4. **Verify**
   ```sh
   bun scripts/site.js check www.example.com
   ```
   It shows the DNS records and probes `/__shield/healthz` through the domain. Watch the site appear on the dashboard under the upstream list.
5. **Lock the origin (recommended).** Otherwise an attacker who learns the origin address skips the shield. Either allow only the shield's outbound address on the origin firewall, or set `ORIGIN_SECRET` and make the origin refuse requests that lack the header `X-Shield-Secret: <value>` (nginx: `if ($http_x_shield_secret != "<value>") { return 403; }`). Keep the origin address private: do not reuse it in other public DNS records.
6. **Roll back** at any time: point DNS back to the origin, then `bun scripts/site.js remove www.example.com`.

## What the shield does for the site
Each site gets its own cache, its own traffic baselines and its own host name in the logs; blocks are per client address across all sites. The origin receives `X-Forwarded-For` (the real client) and `X-Forwarded-Host` (the name the visitor used).

## Compatibility limits (tell the customer)
- **WebSockets, server-sent events and other streaming** are not proxied: responses are buffered whole. Keep those on a separate hostname that does not go through the shield.
- **Request bodies** up to 1 MB (`MAX_BODY_BYTES`); **responses** up to 10 MB (`MAX_RESPONSE_BYTES`). Large downloads and video should be served from a CDN or a separate hostname.
- **Caching** is conservative: only GET requests without cookies or credentials, without a query string, for 5 seconds (60 seconds while under attack or when the origin is down), never for `Set-Cookie`, `private`, `no-store` or `Vary` (other than `Accept-Encoding`) responses.
- Redirects are passed through unchanged; an origin that redirects to its own hostname will bypass the shield for the following requests, so configure the origin to use the public hostname.
- Origins are reached over HTTP/1.1, and the shield forwards the visitor's `Host` as `X-Forwarded-Host`; the `Host` the origin sees is its own address.
- There are no customer accounts or self-service signup: an operator registers sites.
