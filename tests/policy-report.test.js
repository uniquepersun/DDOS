import { expect, test } from "bun:test";
import { openDb, createRequestWriter } from "../shield/src/db.js";
import { createMetrics } from "../shield/src/metrics.js";
import { createDetector } from "../shield/src/detector.js";
import { createPolicy } from "../shield/src/policy.js";
import { startProxy } from "../shield/src/proxy.js";
import { startApi } from "../shield/src/api.js";
import { config } from "../shield/src/config.js";

test("path rules: prefix, case, encoding and slash tricks are refused; trusted addresses and other paths pass; persisted", async () => {
  const db = openDb(":memory:");
  const policy = createPolicy({ db });
  policy.addPath("/WP-login.php");
  expect(() => policy.addPath("/")).toThrow();
  expect(() => policy.addPath("admin")).toThrow();
  for (const p of ["/wp-login.php", "/WP-LOGIN.PHP", "/%77p-login.php", "//wp-login.php", "/wp-login.php.bak"]) expect(policy.matchPath(p)).toBe("/wp-login.php");
  expect(policy.matchPath("/shop")).toBeNull();
  expect(createPolicy({ db }).list().paths).toEqual(["/wp-login.php"]); // survives a restart
  expect(() => policy.addCountry("russia")).toThrow();
  policy.addCountry("ru");
  expect(policy.matchCountry("203.0.113.9")).toBeNull(); // no geolocation database: inactive, never guesses from the demo cities

  const backend = Bun.serve({ port: 0, fetch: () => new Response("ok") });
  const metrics = createMetrics();
  const detector = createDetector({ cfg: config.detector, metrics, db, protect: () => false });
  detector.trust("198.51.100.0/24");
  const cfg = { ...config, proxyPort: 0, upstreams: [`127.0.0.1:${backend.port}`], trustXff: true, detector: config.detector };
  const proxy = startProxy({ cfg, detector, metrics, writer: createRequestWriter(db), log: () => {}, policy });
  const get = (path, ip) => fetch(`http://127.0.0.1:${proxy.port}${path}`, { headers: { "x-forwarded-for": ip } });
  try {
    expect((await get("/wp-login.php", "203.0.113.9")).status).toBe(403);
    expect((await get("/%57P-login.php", "203.0.113.9")).status).toBe(403);
    expect((await get("/wp-login.php", "198.51.100.5")).status).toBe(200); // trusted
    expect((await get("/shop", "203.0.113.9")).status).toBe(200);
  } finally { proxy.stop(); backend.stop(true); }
});

test("report endpoint: every incident with its blocks, traffic series, CSV export safe against formulas", async () => {
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: config.detector, metrics, db });
  const t = Date.now();
  db.run("INSERT INTO incidents (type, started_at, detected_at, ended_at, ttd_ms, recovery_ms, peak_rps, blocked_ips) VALUES ('=cmd|x', ?, ?, ?, 900, 12000, 250, 2)", [t - 60000, t - 59000, t - 40000]);
  db.run("INSERT INTO blocks (ip, rule, detail, created_at, expires_at, ttl_ms, strikes) VALUES ('203.0.113.7', 'ip_rate', 'burst', ?, ?, 60000, 1)", [t - 55000, t + 5000]);
  db.run("INSERT INTO requests (ts, ip, method, path, status, latency_ms, verdict) VALUES (?, '203.0.113.7', 'GET', '/', 403, 1, 'block'), (?, '198.51.100.1', 'GET', '/', 200, 1, 'allow')", [t - 50000, t - 50000]);
  const api = startApi({ cfg: { ...config, dashboardPort: 0, dashboardToken: "tok" }, db, metrics, detector, proxy: { upstreams: [] }, log: () => {} });
  const h = { "x-token": "tok" };
  try {
    const r = await (await fetch(`http://127.0.0.1:${api.port}/api/report?hours=1`, { headers: h })).json();
    expect(r.totals).toMatchObject({ incidents: 1, requestsLogged: 2, blocked: 1, avgDetectMs: 900, avgRecoveryMs: 12000, peakRps: 250 });
    expect(r.incidents[0]).toMatchObject({ requests: 2, blockedRequests: 1, open: false });
    expect(r.incidents[0].blocks[0]).toMatchObject({ ip: "203.0.113.7", rule: "ip_rate" });
    expect(r.byRule[0]).toEqual({ rule: "ip_rate", n: 1 });
    expect(r.traffic.length).toBeGreaterThan(0);
    const csv = await (await fetch(`http://127.0.0.1:${api.port}/api/report.csv`, { headers: h })).text();
    expect(csv.split("\n")[0]).toContain("recovery_ms");
    expect(csv).toContain(`"'=cmd|x"`); // formula neutralised
    expect((await fetch(`http://127.0.0.1:${api.port}/api/policy`, { method: "POST", body: JSON.stringify({ kind: "path", value: "/x" }), headers: { "x-token": "no" } })).status).toBe(403);
  } finally { api.stop(); }
});
