import { expect, test } from "bun:test";
import { openDb, createRequestWriter } from "../shield/src/db.js";
import { createMetrics } from "../shield/src/metrics.js";
import { createDetector } from "../shield/src/detector.js";
import { startProxy } from "../shield/src/proxy.js";
import { startApi } from "../shield/src/api.js";
import { createSites, normalizeHost } from "../shield/src/sites.js";
import { config } from "../shield/src/config.js";

async function raw(port, text) {
  let out = "";
  await new Promise((resolve) => {
    Bun.connect({ hostname: "127.0.0.1", port, socket: { open(s) { s.write(text); }, data(_s, d) { out += new TextDecoder().decode(d); }, close: resolve, error: resolve } });
    setTimeout(resolve, 2000);
  });
  return out;
}
const origin = (name, extra = () => null) => Bun.serve({ port: 0, fetch: (r) => { const u = new URL(r.url); return u.pathname === "/healthz" ? new Response("ok") : extra(r) ?? new Response(`${name}:${u.pathname}|xff=${r.headers.get("x-forwarded-for") ?? ""}|xfh=${r.headers.get("x-forwarded-host") ?? ""}`); } });

function multi(extraCfg = {}) {
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const cfg = { ...config, upstreams: [], allowPrivateOrigins: true, ...extraCfg };
  const detector = createDetector({ cfg: cfg.detector, metrics, db, protect: () => false });
  const sites = createSites({ db, cfg });
  const proxy = startProxy({ cfg: { ...cfg, proxyPort: 0 }, detector, metrics, writer: createRequestWriter(db), log: () => {}, sites });
  return { db, sites, proxy, detector, metrics, cfg, stop() { proxy.stop(); sites.stop(); } };
}

test("host names are normalised", () => {
  expect(normalizeHost("Shop.Example.COM:8080")).toBe("shop.example.com");
  expect(normalizeHost("shop.example.com.")).toBe("shop.example.com");
  expect(normalizeHost("[::1]:80")).toBe("::1");
});

test("origins pointing at internal or non-http targets are refused (SSRF guard); public IP literals are accepted", async () => {
  const sites = createSites({ cfg: { ...config, upstreams: [], allowPrivateOrigins: false } });
  try {
    for (const bad of ["http://169.254.169.254/latest", "http://127.0.0.1:9001", "http://10.0.0.5", "http://[::1]/", "http://localhost", "ftp://93.184.216.34", "http://user:pw@93.184.216.34", "not a url"])
      await expect(sites.add("shop.example.com", [bad])).rejects.toThrow();
    await expect(sites.add("not a host", ["http://93.184.216.34"])).rejects.toThrow(/domain name/);
    await expect(sites.add("shop.example.com", [])).rejects.toThrow();
    expect((await sites.add("Shop.Example.com", ["http://93.184.216.34"])).host).toBe("shop.example.com");
  } finally { sites.stop(); }
});

test("sites survive a restart (persisted in SQLite)", async () => {
  const db = openDb(":memory:");
  const cfg = { ...config, upstreams: [], allowPrivateOrigins: true };
  const a = createSites({ db, cfg });
  await a.add("shop.example.com", ["http://127.0.0.1:9"]);
  a.stop();
  const b = createSites({ db, cfg });
  try { expect(b.list().map((s) => s.host)).toEqual(["shop.example.com"]); } finally { b.stop(); }
});

test("two sites route by Host, never share a cache entry, and unknown hosts get 404", async () => {
  const a = origin("A"), b = origin("B");
  const m = multi();
  try {
    await m.sites.add("a.test", [`http://127.0.0.1:${a.port}`]);
    await m.sites.add("b.test", [`http://127.0.0.1:${b.port}`]);
    const get = (host, path = "/x") => raw(m.proxy.port, `GET ${path} HTTP/1.1\r\nHost: ${host}\r\n\r\n`);
    for (let i = 0; i < 2; i++) { // second round is answered from the cache: it must still be the right site's
      expect(await get("a.test")).toContain("A:/x");
      expect(await get("b.test:8080")).toContain("B:/x");
    }
    expect(await get("a.test")).not.toContain("B:/x");
    const unknown = await get("evil.test");
    expect(unknown).toContain("404");
    expect(unknown).toContain("no protected site");
    expect(m.proxy.upstreams.length).toBe(2);
  } finally { m.stop(); a.stop(true); b.stop(true); }
}, 20000);

test("the origin sees the real client address and the original host name in X-Forwarded-*", async () => {
  const o = origin("O");
  const m = multi();
  try {
    await m.sites.add("a.test", [`http://127.0.0.1:${o.port}`]);
    const out = await raw(m.proxy.port, "GET /h HTTP/1.1\r\nHost: a.test\r\nCookie: s=1\r\n\r\n");
    expect(out).toContain("xff=127.0.0.1");
    expect(out).toContain("xfh=a.test");
  } finally { m.stop(); o.stop(true); }
});

test("a platform header (Fly-Client-IP) names the client only when the peer is a trusted proxy", async () => {
  const o = origin("O");
  const trusted = multi({ clientIpHeader: "Fly-Client-IP", trustPrivatePeers: true });
  const untrusted = multi({ clientIpHeader: "Fly-Client-IP", trustPrivatePeers: false });
  try {
    for (const m of [trusted, untrusted]) await m.sites.add("a.test", [`http://127.0.0.1:${o.port}`]);
    const req = "GET /who HTTP/1.1\r\nHost: a.test\r\nFly-Client-IP: 203.0.113.9\r\n\r\n";
    expect(await raw(trusted.proxy.port, req)).toContain("xff=203.0.113.9");
    expect(await raw(untrusted.proxy.port, req)).toContain("xff=127.0.0.1"); // spoofable header ignored
    expect(await raw(trusted.proxy.port, req.replace("/who", "/who2").replace("203.0.113.9", "not-an-ip"))).toContain("xff=127.0.0.1");
  } finally { trusted.stop(); untrusted.stop(); o.stop(true); }
}, 15000);

test("a trusted platform proxy is not blocked for many connections, and the client behind it still is judged by its own address", async () => {
  const o = origin("O");
  const m = multi({ trustPrivatePeers: true, clientIpHeader: "Fly-Client-IP", detector: { ...config.detector, ipLimit: 20 } });
  try {
    await m.sites.add("a.test", [`http://127.0.0.1:${o.port}`]);
    const codes = [];
    for (let i = 0; i < 30; i++) codes.push((await raw(m.proxy.port, "GET /p HTTP/1.1\r\nHost: a.test\r\nFly-Client-IP: 198.51.100.7\r\n\r\n")).match(/HTTP\/1.1 (\d+)/)?.[1]);
    expect(codes).toContain("403"); // the real client is blocked...
    expect(m.detector.isBlocked("127.0.0.1")).toBe(false); // ...not the proxy that carries everyone
    const other = await raw(m.proxy.port, "GET /p HTTP/1.1\r\nHost: a.test\r\nFly-Client-IP: 198.51.100.8\r\n\r\n");
    expect(other).toContain("200");
  } finally { m.stop(); o.stop(true); }
}, 20000);

test("an origin response larger than the cap is refused with 502, not buffered", async () => {
  const o = origin("O", (r) => (new URL(r.url).pathname === "/big" ? new Response(new Uint8Array(3_000_000)) : null));
  const m = multi({ maxResponseBytes: 1_000_000 });
  try {
    await m.sites.add("a.test", [`http://127.0.0.1:${o.port}`]);
    expect(await raw(m.proxy.port, "GET /big HTTP/1.1\r\nHost: a.test\r\n\r\n")).toContain("502");
    expect(m.sites.origins()[0].healthy).toBe(true); // too big is not "down"
    expect(await raw(m.proxy.port, "GET /small HTTP/1.1\r\nHost: a.test\r\n\r\n")).toContain("200");
  } finally { m.stop(); o.stop(true); }
}, 20000);

test("sites API: register, hide origins from anonymous readers, allow-check for TLS, remove", async () => {
  const o = origin("O");
  const m = multi();
  const api = startApi({ cfg: { ...m.cfg, dashboardPort: 0 }, db: m.db, metrics: m.metrics, detector: m.detector, proxy: m.proxy, sites: m.sites, log: () => {} });
  const url = (p) => `http://127.0.0.1:${api.port}${p}`;
  const ctl = { "x-token": "" };
  try {
    expect((await fetch(url("/api/sites"), { method: "POST", body: "{}" })).status).toBe(403); // no control header
    expect((await fetch(url("/api/sites"), { method: "POST", headers: ctl, body: JSON.stringify({ host: "a.test", origins: ["ftp://x"] }) })).status).toBe(400);
    const ok = await fetch(url("/api/sites"), { method: "POST", headers: ctl, body: JSON.stringify({ host: "a.test", origins: [`http://127.0.0.1:${o.port}`] }) });
    expect(ok.status).toBe(200);
    const anon = await (await fetch(url("/api/sites"))).json();
    expect(anon[0].origins).toBe(1); // a count, not the secret origin address
    const full = await (await fetch(url("/api/sites"), { headers: ctl })).json();
    expect(full[0].origins[0].base).toContain("127.0.0.1");
    expect((await fetch(url("/api/allow?domain=a.test"))).status).toBe(200);
    expect((await fetch(url("/api/allow?domain=nope.test"))).status).toBe(404);
    expect((await fetch(url("/api/sites?host=a.test"), { method: "DELETE" })).status).toBe(403);
    expect((await (await fetch(url("/api/sites?host=a.test"), { method: "DELETE", headers: ctl })).json()).ok).toBe(true);
    expect((await fetch(url("/api/allow?domain=a.test"))).status).toBe(404);
  } finally { api.stop(); m.stop(); o.stop(true); }
}, 20000);

test("health endpoint: a shield with no sites yet is healthy (so a platform check passes before onboarding)", async () => {
  const m = multi();
  try {
    const out = await raw(m.proxy.port, "GET /__shield/healthz HTTP/1.1\r\nHost: anything\r\n\r\n");
    expect(out).toContain("200");
    expect(out).toContain('"backendsUp":0');
  } finally { m.stop(); }
});

test("origin secret is sent to origins, client-supplied copies are replaced, and Vary responses are not cached", async () => {
  let n = 0;
  const o = origin("O", (r) => (new URL(r.url).pathname === "/v" ? new Response(`v${++n}`, { headers: { vary: "Accept-Language" } }) : new Response(`secret=${r.headers.get("x-shield-secret")}`)));
  const m = multi({ originSecret: "s3cr3t" });
  try {
    await m.sites.add("a.test", [`http://127.0.0.1:${o.port}`]);
    expect(await raw(m.proxy.port, "GET /s HTTP/1.1\r\nHost: a.test\r\nX-Shield-Secret: forged\r\n\r\n")).toContain("secret=s3cr3t");
    const a = await raw(m.proxy.port, "GET /v HTTP/1.1\r\nHost: a.test\r\nAccept-Language: en\r\n\r\n");
    const b = await raw(m.proxy.port, "GET /v HTTP/1.1\r\nHost: a.test\r\nAccept-Language: hi\r\n\r\n");
    expect(a).toContain("v1");
    expect(b).toContain("v2");
  } finally { m.stop(); o.stop(true); }
}, 15000);

test("per-site counters count registered sites only (a spoofed Host cannot grow them) and are shown by the sites API", async () => {
  const o = origin("O");
  const m = multi();
  const api = startApi({ cfg: { ...m.cfg, dashboardPort: 0 }, db: m.db, metrics: m.metrics, detector: m.detector, proxy: m.proxy, sites: m.sites, log: () => {} });
  try {
    await m.sites.add("a.test", [`http://127.0.0.1:${o.port}`]);
    for (let i = 0; i < 3; i++) await raw(m.proxy.port, `GET /p${i} HTTP/1.1\r\nHost: a.test\r\n\r\n`);
    for (let i = 0; i < 5; i++) await raw(m.proxy.port, `GET / HTTP/1.1\r\nHost: junk${i}.example\r\n\r\n`);
    expect(Object.keys(m.metrics.siteStats())).toEqual(["a.test"]);
    const row = (await (await fetch(`http://127.0.0.1:${api.port}/api/sites`)).json())[0];
    expect(row.requests).toBe(3);
    expect(row.blocked).toBe(0);
  } finally { api.stop(); m.stop(); o.stop(true); }
}, 15000);
