#!/usr/bin/env bun
// Onboard a website onto the shield. Usage:
//   bun scripts/site.js add <domain> <origin-url> [more-origin-urls...]
//   bun scripts/site.js list | remove <domain> | check <domain>
// Env: SHIELD_API (default http://127.0.0.1:8000), SHIELD_TOKEN (the DASHBOARD_TOKEN), SHIELD_TARGET (the shield's public hostname, e.g. my-shield.fly.dev, for DNS instructions)
import { resolveCname, resolve4, resolve6 } from "node:dns/promises";

const api = process.env.SHIELD_API ?? "http://127.0.0.1:8000";
const target = process.env.SHIELD_TARGET ?? "";
const call = (path, init = {}) => fetch(api + path, { ...init, headers: { "x-token": process.env.SHIELD_TOKEN ?? "" } }).then(async (r) => ({ status: r.status, body: await r.json().catch(() => null) }));
const die = (msg) => { console.error(msg); process.exit(1); };
const [cmd, domain, ...origins] = process.argv.slice(2);

if (cmd === "add") {
  if (!domain || !origins.length) die("usage: bun scripts/site.js add <domain> <origin-url> [origin-url...]");
  const r = await call("/api/sites", { method: "POST", body: JSON.stringify({ host: domain, origins }) });
  if (r.status !== 200) die(`could not add ${domain}: ${r.body?.error ?? r.status}`);
  console.log(`Added ${r.body.host} -> ${r.body.origins.join(", ")}\n`);
  console.log("Next, point the domain's DNS at the shield:");
  console.log(target ? `  subdomain (www, app, shop):  CNAME  ${domain}  ->  ${target}\n  apex domain (example.com):   A / AAAA records with the addresses shown by your host (CNAME is not allowed at the apex)` : "  set SHIELD_TARGET=<the shield's public hostname> to print exact records");
  console.log(`Then verify:  bun scripts/site.js check ${domain}`);
} else if (cmd === "list") {
  const r = await call("/api/sites");
  if (r.status !== 200) die(`list failed: ${r.status}`);
  for (const s of r.body) console.log(`${s.host}  origins: ${Array.isArray(s.origins) ? s.origins.map((o) => `${o.base}${o.healthy ? "" : " (DOWN)"}`).join(", ") : `${s.healthy}/${s.origins} healthy (pass SHIELD_TOKEN to see them)`}`);
  if (!r.body.length) console.log("no sites registered");
} else if (cmd === "remove") {
  if (!domain) die("usage: bun scripts/site.js remove <domain>");
  const r = await call(`/api/sites?host=${encodeURIComponent(domain)}`, { method: "DELETE" });
  console.log(r.body?.ok ? `removed ${domain}` : r.status === 403 ? "forbidden: set SHIELD_TOKEN" : `${domain} was not registered`);
} else if (cmd === "check") {
  if (!domain) die("usage: bun scripts/site.js check <domain>");
  const cname = await resolveCname(domain).catch(() => []);
  const addrs = [...(await resolve4(domain).catch(() => [])), ...(await resolve6(domain).catch(() => []))];
  console.log(`DNS: CNAME ${cname.join(", ") || "-"} | addresses ${addrs.join(", ") || "-"}`);
  if (target) console.log(cname.some((c) => c.replace(/\.$/, "") === target) ? "DNS points at the shield (CNAME)" : "DNS does not CNAME to " + target + " (fine if you use A/AAAA records)");
  const probe = await fetch(`http://${domain}/__shield/healthz`, { signal: AbortSignal.timeout(5000) }).catch((e) => ({ error: String(e) }));
  console.log(probe.headers?.get("x-shield") ? `Traffic for ${domain} is flowing through the shield: ${await probe.text()}` : `Not reaching the shield yet (${probe.error ?? "HTTP " + probe.status}). DNS changes can take a while to propagate.`);
} else die("commands: add | list | remove | check");
