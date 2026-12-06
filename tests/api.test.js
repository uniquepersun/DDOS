import { expect, test } from "bun:test";
import { openDb } from "../shield/src/db.js";
import { createMetrics } from "../shield/src/metrics.js";
import { createDetector } from "../shield/src/detector.js";
import { startApi } from "../shield/src/api.js";
import { config } from "../shield/src/config.js";

test("API survives hostile query strings and bodies", async () => {
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: config.detector, metrics, db });
  const api = startApi({ cfg: { ...config, dashboardPort: 0 }, db, metrics, detector, proxy: { upstreams: [] }, log: () => {} });
  const get = (p, o) => fetch(`http://127.0.0.1:${api.port}` + p, o);
  try {
    const big = await get("/api/series?n=300000000");
    expect((await big.json()).length).toBeLessThanOrEqual(180);
    for (const q of ["abc", "-1", "", "1e9"]) expect((await get("/api/requests?limit=" + q, { headers: { "x-token": "" } })).status).toBe(200);
    expect((await get("/api/series?n=abc")).status).toBe(200);
    expect((await get("/api/unblock", { method: "POST", body: "notjson", headers: { "x-token": "" } })).status).toBe(400);
    expect((await get("/api/unblock", { method: "POST", body: '{"ip":5}', headers: { "x-token": "" } })).status).toBe(400);
    expect((await get("/api/nope")).status).toBe(404);
    expect((await get("/api/stats")).status).toBe(200);
  } finally { api.stop(); }
}, 10000);

import { isPrivateIp } from "../shield/src/api.js";

test("control endpoints: private-address check and token mode", async () => {
  for (const ip of ["127.0.0.1", "::1", "::ffff:192.168.1.5", "10.2.3.4", "172.20.0.1", "fd00::1"]) expect(isPrivateIp(ip)).toBe(true);
  for (const ip of ["8.8.8.8", "172.32.0.1", "203.0.113.9", "", undefined]) expect(isPrivateIp(ip)).toBe(false);
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: config.detector, metrics, db });
  const api = startApi({ cfg: { ...config, dashboardPort: 0, dashboardToken: "s3cret" }, db, metrics, detector, proxy: { upstreams: [] }, log: () => {} });
  try {
    const post = (h) => fetch(`http://127.0.0.1:${api.port}/api/reset`, { method: "POST", headers: h });
    expect((await post({})).status).toBe(403);
    expect((await post({ "x-token": "nope" })).status).toBe(403);
    expect((await post({ "x-token": "s3cret" })).status).toBe(200);
  } finally { api.stop(); }
});

test("control endpoints need the custom header even from a private address; a wrong-length token does not crash", async () => {
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: config.detector, metrics, db });
  const open = startApi({ cfg: { ...config, dashboardPort: 0 }, db, metrics, detector, proxy: { upstreams: [] }, log: () => {} });
  const tok = startApi({ cfg: { ...config, dashboardPort: 0, dashboardToken: "abcdef" }, db, metrics, detector, proxy: { upstreams: [] }, log: () => {} });
  try {
    expect((await fetch(`http://127.0.0.1:${open.port}/api/reset`, { method: "POST" })).status).toBe(403); // simple cross-site POST shape
    expect((await fetch(`http://127.0.0.1:${open.port}/api/reset`, { method: "POST", headers: { "x-token": "" } })).status).toBe(200);
    expect((await fetch(`http://127.0.0.1:${tok.port}/api/reset`, { method: "POST", headers: { "x-token": "x" } })).status).toBe(403);
  } finally { open.stop(); tok.stop(); }
});

test("dashboard streams are capped", async () => {
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: config.detector, metrics, db });
  const api = startApi({ cfg: { ...config, dashboardPort: 0 }, db, metrics, detector, proxy: { upstreams: [] }, log: () => {} });
  const ctl = [];
  try {
    const codes = [];
    for (let i = 0; i < 22; i++) { const c = new AbortController(); ctl.push(c); codes.push((await fetch(`http://127.0.0.1:${api.port}/api/stream`, { signal: c.signal })).status); }
    expect(codes.filter((c) => c === 200).length).toBe(20);
    expect(codes.filter((c) => c === 503).length).toBe(2);
  } finally { ctl.forEach((c) => c.abort()); api.stop(); }
});

test("raw client logs and exact detector limits are for operators only; the TLS allow-check answers only for registered domains", async () => {
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: config.detector, metrics, db });
  const api = startApi({ cfg: { ...config, dashboardPort: 0, dashboardToken: "tok" }, db, metrics, detector, proxy: { upstreams: [], sites: null }, sites: { has: (h) => h === "a.test", list: () => [] }, log: () => {} });
  const url = (p) => `http://127.0.0.1:${api.port}${p}`;
  try {
    expect((await fetch(url("/api/requests"))).status).toBe(403); // no control header
    expect((await fetch(url("/api/requests"), { headers: { "x-token": "wrong" } })).status).toBe(403);
    expect((await fetch(url("/api/requests"), { headers: { "x-token": "tok" } })).status).toBe(200);
    const anon = await (await fetch(url("/api/info"))).json();
    expect(anon.limits).toBeUndefined(); // thresholds are an attacker's map
    expect((await (await fetch(url("/api/info"), { headers: { "x-token": "tok" } })).json()).limits).toBeDefined();
    expect((await fetch(url("/api/allow?domain=a.test"))).status).toBe(200);
    expect((await fetch(url("/api/allow?domain=other.test"))).status).toBe(404);
  } finally { api.stop(); }
});

import { createSites } from "../shield/src/sites.js";

test("adding a site from the dashboard: probes the origin, reports a login wall, needs the token", async () => {
  const origin = Bun.serve({ port: 0, fetch: (r) => (new URL(r.url).pathname === "/" && r.headers.get("x-test") ? new Response("no", { status: 200 }) : new Response("login", { status: 401 })) });
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: config.detector, metrics, db });
  const cfg = { ...config, dashboardPort: 0, dashboardToken: "tok", allowPrivateOrigins: true, publicHost: "shield.fly.dev" };
  const sites = createSites({ cfg, log: () => {} });
  const api = startApi({ cfg, db, metrics, detector, proxy: { upstreams: [] }, sites, log: () => {} });
  const url = `http://127.0.0.1:${api.port}`;
  try {
    const body = JSON.stringify({ host: "shop.example.com", origins: [`http://127.0.0.1:${origin.port}`] });
    expect((await fetch(url + "/api/sites", { method: "POST", body, headers: { "x-token": "wrong" } })).status).toBe(403);
    const r = await (await fetch(url + "/api/sites", { method: "POST", body, headers: { "x-token": "tok" } })).json();
    expect(r.host).toBe("shop.example.com");
    expect(r.originStatus).toBe(401);
    expect((await (await fetch(url + "/api/info")).json()).publicHost).toBe("shield.fly.dev");
  } finally { api.stop(); sites.stop(); origin.stop(true); }
});

test("manual block and trusted endpoints need the token and refuse private addresses", async () => {
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: config.detector, metrics, db });
  const api = startApi({ cfg: { ...config, dashboardPort: 0, dashboardToken: "tok" }, db, metrics, detector, proxy: { upstreams: [] }, log: () => {} });
  const call = (m, p, body, tok = "tok") => fetch(`http://127.0.0.1:${api.port}${p}`, { method: m, body: body && JSON.stringify(body), headers: { "x-token": tok } });
  try {
    expect((await call("POST", "/api/block", { ip: "203.0.113.5" }, "bad")).status).toBe(403);
    expect((await call("POST", "/api/block", { ip: "203.0.113.5", minutes: 60 })).status).toBe(200);
    expect(detector.isBlocked("203.0.113.5")).toBe(true);
    expect((await call("POST", "/api/block", { ip: "10.0.0.1" })).status).toBe(400);
    expect((await call("POST", "/api/block", { ip: "::ffff:127.0.0.1" })).status).toBe(400);
    expect((await call("POST", "/api/block", { ip: "nonsense" })).status).toBe(400);
    expect((await call("POST", "/api/trusted", { entry: "0.0.0.0/0" })).status).toBe(400);
    expect((await call("POST", "/api/trusted", { entry: "203.0.113.5" })).status).toBe(200);
    expect(detector.isBlocked("203.0.113.5")).toBe(false);
    expect(await (await call("GET", "/api/trusted")).json()).toEqual(["203.0.113.5"]);
    expect((await (await call("DELETE", "/api/trusted?entry=203.0.113.5")).json()).ok).toBe(true);
  } finally { api.stop(); }
});

test("traffic log: filters, paging, clients summary; token required", async () => {
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: config.detector, metrics, db });
  const t = Date.now();
  for (let i = 0; i < 5; i++) db.run("INSERT INTO requests (ts, ip, method, host, path, ua, status, latency_ms, verdict, rule) VALUES (?, '203.0.113.1', 'GET', 'a.example.com', '/login', 'bot', 403, 1, 'block', 'ip_rate')", [t - i]);
  db.run("INSERT INTO requests (ts, ip, method, host, path, ua, status, latency_ms, verdict) VALUES (?, '198.51.100.2', 'GET', 'b.example.com', '/home', 'firefox', 200, 2, 'allow')", [t]);
  detector.manualBlock("203.0.113.1", 5);
  const api = startApi({ cfg: { ...config, dashboardPort: 0, dashboardToken: "tok" }, db, metrics, detector, proxy: { upstreams: [] }, log: () => {} });
  const get = (p, tok = "tok") => fetch(`http://127.0.0.1:${api.port}${p}`, { headers: { "x-token": tok } }).then(async (r) => [r.status, await r.json()]);
  try {
    expect((await get("/api/requests", "no"))[0]).toBe(403);
    expect((await get("/api/clients", "no"))[0]).toBe(403);
    expect((await get("/api/requests"))[1].length).toBe(6);
    expect((await get("/api/requests?ip=203.0.113.1"))[1].length).toBe(5);
    expect((await get("/api/requests?verdict=refused"))[1].every((r) => r.verdict !== "allow")).toBe(true);
    expect((await get("/api/requests?path=LOG&host=a.example.com"))[1].length).toBe(5);
    const page1 = (await get("/api/requests?limit=4"))[1], page2 = (await get(`/api/requests?limit=4&before=${page1.at(-1).id}`))[1];
    expect(page1.length + page2.length).toBe(6);
    expect(new Set([...page1, ...page2].map((r) => r.id)).size).toBe(6);
    expect((await get("/api/requests?ip=x' OR 1=1 --"))[1].length).toBe(0); // bound, not spliced
    const clients = (await get("/api/clients"))[1];
    expect(clients[0]).toMatchObject({ ip: "203.0.113.1", requests: 5, refused: 5, blocked: true });
    expect(clients[1]).toMatchObject({ ip: "198.51.100.2", requests: 1, refused: 0, blocked: false });
  } finally { api.stop(); }
});
