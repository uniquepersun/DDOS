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
  const api = startApi({ cfg: { ...config, dashboardPort: 18200 }, db, metrics, detector, proxy: { upstreams: [] }, log: () => {} });
  const get = (p, o) => fetch("http://127.0.0.1:18200" + p, o);
  try {
    const big = await get("/api/series?n=300000000");
    expect((await big.json()).length).toBeLessThanOrEqual(180);
    for (const q of ["abc", "-1", "", "1e9"]) expect((await get("/api/requests?limit=" + q)).status).toBe(200);
    expect((await get("/api/series?n=abc")).status).toBe(200);
    expect((await get("/api/unblock", { method: "POST", body: "notjson" })).status).toBe(400);
    expect((await get("/api/unblock", { method: "POST", body: '{"ip":5}' })).status).toBe(400);
    expect((await get("/api/nope")).status).toBe(404);
    expect((await get("/api/stats")).status).toBe(200);
  } finally { api.stop(); }
}, 10000);
