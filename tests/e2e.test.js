import { expect, test } from "bun:test";
import { openDb, createRequestWriter } from "../shield/src/db.js";
import { createMetrics } from "../shield/src/metrics.js";
import { createDetector } from "../shield/src/detector.js";
import { startProxy } from "../shield/src/proxy.js";
import { startApi } from "../shield/src/api.js";
import { config } from "../shield/src/config.js";

test("flood through the proxy gets blocked, the site stays up for others, and the API reports it", async () => {
  const backend = Bun.serve({ port: 0, fetch: (r) => new Response(new URL(r.url).pathname === "/healthz" ? "ok" : "hello") });
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: { ...config.detector, ipLimit: 20 }, metrics, db });
  const log = () => {};
  const cfg = { ...config, trustXff: true, proxyPort: 0, dashboardPort: 0, upstreams: [`127.0.0.1:${backend.port}`] };
  const proxy = startProxy({ cfg, detector, metrics, writer: createRequestWriter(db), log });
  const api = startApi({ cfg, db, metrics, detector, proxy, log });
  const hit = (ip) => fetch(`http://127.0.0.1:${proxy.port}/x`, { headers: { "x-forwarded-for": ip } });
  try {
    const codes = [];
    for (let i = 0; i < 30; i++) codes.push((await hit("7.7.7.7")).status);
    expect(codes).toContain(200);
    expect(codes.at(-1)).toBe(403);
    expect((await hit("8.8.8.8")).status).toBe(200);
    const stats = await (await fetch(`http://127.0.0.1:${api.port}/api/stats`)).json();
    expect(stats.activeBlocks).toBe(1);
    expect(stats.counters.blocked).toBeGreaterThan(0);
  } finally {
    proxy.stop(); api.stop(); backend.stop(true);
  }
});
