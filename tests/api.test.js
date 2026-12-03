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
