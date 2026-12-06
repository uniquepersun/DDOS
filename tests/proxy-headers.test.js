import { expect, test } from "bun:test";
import { openDb, createRequestWriter } from "../shield/src/db.js";
import { createMetrics } from "../shield/src/metrics.js";
import { createDetector } from "../shield/src/detector.js";
import { createSites } from "../shield/src/sites.js";
import { startProxy } from "../shield/src/proxy.js";
import { config } from "../shield/src/config.js";

test("origin headers reach the visitor, redirects to the origin are rewritten, client identity headers are not forwarded", async () => {
  let seen;
  const backend = Bun.serve({ port: 0, fetch: (r) => {
    const p = new URL(r.url).pathname;
    if (p === "/healthz") return new Response("ok");
    seen = r.headers;
    if (p === "/go") return new Response(null, { status: 302, headers: { location: `http://127.0.0.1:${backend.port}/next?a=1` } });
    return new Response(Bun.gzipSync(new TextEncoder().encode("hello hello hello")), { headers: {
      "content-encoding": "gzip", "content-type": "text/plain", etag: '"v1"', "content-security-policy": "default-src 'self'",
      "strict-transport-security": "max-age=63072000", "access-control-allow-origin": "https://app.example", "alt-svc": 'h3=":443"',
    } });
  } });
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: config.detector, metrics, db, protect: () => false });
  const cfg = { ...config, proxyPort: 0, upstreams: [], allowPrivateOrigins: true, originSecret: "s3", detector: config.detector };
  const sites = createSites({ cfg, log: () => {} });
  await sites.add("shop.example.com", [`http://127.0.0.1:${backend.port}`]);
  const proxy = startProxy({ cfg, detector, metrics, writer: createRequestWriter(db), log: () => {}, sites });
  try {
    const get = (path, headers = {}) => fetch(`http://127.0.0.1:${proxy.port}${path}`, { headers: { host: "shop.example.com", ...headers }, redirect: "manual" });
    const r = await get("/page", { "cf-connecting-ip": "1.2.3.4", "x-real-ip": "5.6.7.8", forwarded: "for=9.9.9.9", "true-client-ip": "2.2.2.2", "x-shield-secret": "forged" });
    expect(await r.text()).toBe("hello hello hello");
    expect(r.headers.get("etag")).toBe('"v1"');
    expect(r.headers.get("content-security-policy")).toBe("default-src 'self'");
    expect(r.headers.get("strict-transport-security")).toBe("max-age=63072000");
    expect(r.headers.get("access-control-allow-origin")).toBe("https://app.example");
    expect(r.headers.get("alt-svc")).toBeNull();
    expect(seen.get("cf-connecting-ip")).toBeNull();
    expect(seen.get("forwarded")).toBeNull();
    expect(seen.get("true-client-ip")).toBeNull();
    expect(seen.get("x-real-ip")).toBe("127.0.0.1"); // the shield's own view of the client, not the forged one
    expect(seen.get("x-shield-secret")).toBe("s3");
    expect(seen.get("x-forwarded-host")).toBe("shop.example.com");
    const red = await get("/go");
    expect(red.status).toBe(302);
    expect(red.headers.get("location")).toBe("//shop.example.com/next?a=1");
  } finally { proxy.stop(); sites.stop(); backend.stop(true); }
});
