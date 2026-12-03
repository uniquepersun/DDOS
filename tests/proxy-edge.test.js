import { expect, test } from "bun:test";
import { openDb, createRequestWriter } from "../shield/src/db.js";
import { createMetrics } from "../shield/src/metrics.js";
import { createDetector } from "../shield/src/detector.js";
import { startProxy } from "../shield/src/proxy.js";
import { config } from "../shield/src/config.js";

// raw HTTP over TCP so we can send things fetch() refuses to (bad targets, odd headers)
async function raw(port, text) {
  let out = "";
  await new Promise((resolve) => {
    Bun.connect({ hostname: "127.0.0.1", port, socket: {
      open(s) { s.write(text); },
      data(_s, d) { out += new TextDecoder().decode(d); },
      close: resolve, error: resolve,
    } });
    setTimeout(resolve, 1500);
  });
  return out;
}

function stack(port, backendFetch, detectorCfg = {}) {
  const backend = Bun.serve({ port: 0, fetch: (r) => (new URL(r.url).pathname === "/healthz" ? new Response("ok") : backendFetch(r)) });
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: { ...config.detector, ...detectorCfg }, metrics, db, protect: () => false });
  const cfg = { ...config, proxyPort: port, upstreams: [`127.0.0.1:${backend.port}`], detector: { ...config.detector, ...detectorCfg } };
  const proxy = startProxy({ cfg, detector, metrics, writer: createRequestWriter(db), log: () => {} });
  return { proxy, backend, detector, port: proxy.port, stop() { proxy.stop(); backend.stop(true); } };
}

test("a malformed request target must not take the healthy backend out of rotation", async () => {
  const s = stack(0, () => new Response("hello"));
  try {
    await raw(s.port, "GET nonsense HTTP/1.1\r\nHost: x\r\n\r\n");
    await raw(s.port, "GET http://evil.example/ HTTP/1.1\r\nHost: x\r\n\r\n");
    expect(s.proxy.upstreams[0].healthy).toBe(true);
    expect(await raw(s.port, "GET /ok HTTP/1.1\r\nHost: x\r\n\r\n")).toContain("200");
  } finally { s.stop(); }
});

test("redirects keep their Location header", async () => {
  const s = stack(0, () => new Response(null, { status: 302, headers: { location: "/elsewhere" } }));
  try {
    expect((await raw(s.port, "GET /r HTTP/1.1\r\nHost: x\r\n\r\n")).toLowerCase()).toContain("location: /elsewhere");
  } finally { s.stop(); }
});

test("responses to authenticated or cookie-setting requests are never shared via the cache", async () => {
  let n = 0;
  const s = stack(0, () => new Response("user-" + ++n, { headers: { "set-cookie": "sid=" + n } }));
  try {
    await raw(s.port, "GET /me HTTP/1.1\r\nHost: x\r\nCookie: sid=alice\r\n\r\n");
    const second = await raw(s.port, "GET /me HTTP/1.1\r\nHost: x\r\nCookie: sid=bob\r\n\r\n");
    expect(second).toContain("user-2");
  } finally { s.stop(); }
});

test("connection-flood bookkeeping does not leak: an IP can connect again after its sockets close", async () => {
  const s = stack(0, () => new Response("hello"), { maxConnsPerIp: 3 });
  try {
    const socks = [];
    for (let i = 0; i < 8; i++) socks.push(await Bun.connect({ hostname: "127.0.0.1", port: s.port, socket: { data() {}, close() {}, error() {}, open() {} } }).catch(() => null)); // later ones are refused once blocked
    await Bun.sleep(200);
    socks.forEach((x) => x?.end());
    await Bun.sleep(300);
    s.detector.unblock("127.0.0.1", "test");
    expect(await raw(s.port, "GET /ok HTTP/1.1\r\nHost: x\r\n\r\n")).toContain("200");
  } finally { s.stop(); }
});

test("chunked request bodies and garbage do not hang or crash the proxy", async () => {
  const s = stack(0, () => new Response("hello"));
  try {
    const t = Date.now();
    await raw(s.port, "POST /x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
    expect(Date.now() - t).toBeLessThan(1400);
    await raw(s.port, "\x00\x01\x02garbage\r\n\r\n");
    expect(await raw(s.port, "GET /ok HTTP/1.1\r\nHost: x\r\n\r\n")).toContain("200");
  } finally { s.stop(); }
});

test("slowloris: a connection that never finishes its headers is dropped and repeat offenders blocked", async () => {
  const backend = Bun.serve({ port: 0, fetch: (r) => (new URL(r.url).pathname === "/healthz" ? new Response("ok") : new Response("hello")) });
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: config.detector, metrics, db, protect: () => false });
  const cfg = { ...config, proxyPort: 0, headerTimeoutMs: 150, upstreams: [`127.0.0.1:${backend.port}`] };
  const proxy = startProxy({ cfg, detector, metrics, writer: createRequestWriter(db), log: () => {} });
  try {
    for (let i = 0; i < 3; i++) await raw(proxy.port, "GET /slow HTTP/1.1\r\nHost: x\r\n"); // never sends the blank line
    expect(metrics.counters.slow).toBeGreaterThanOrEqual(3);
    expect(detector.isBlocked("127.0.0.1")).toBe(true);
  } finally { proxy.stop(); backend.stop(true); }
}, 15000);

test("oversized headers get 431 and do not exhaust memory", async () => {
  const s = stack(0, () => new Response("hello"));
  try {
    const out = await raw(s.port, "GET / HTTP/1.1\r\nX-Big: " + "a".repeat(40000));
    expect(out).toContain("431");
  } finally { s.stop(); }
});

test("a body larger than the limit is rejected with 413, not silently truncated", async () => {
  let got = -1;
  const s = stack(0, async (r) => { got = (await r.text()).length; return new Response("ok"); });
  try {
    const out = await raw(s.port, "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 2000000\r\n\r\n" + "a".repeat(2000000));
    expect(out).toContain("413");
    expect(got).toBe(-1); // never reached the backend
  } finally { s.stop(); }
});

test("backend failure: requests fail over, 502 when all are down, and service recovers when one returns", async () => {
  const mk = (port = 0) => Bun.serve({ port, fetch: (r) => (new URL(r.url).pathname === "/healthz" ? new Response("ok") : new Response("up " + r.url.length)) });
  const a = mk(), b = mk();
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: config.detector, metrics, db, protect: () => false });
  const cfg = { ...config, proxyPort: 0, upstreams: [`127.0.0.1:${a.port}`, `127.0.0.1:${b.port}`] };
  const proxy = startProxy({ cfg, detector, metrics, writer: createRequestWriter(db), log: () => {} });
  const hit = (n) => raw(proxy.port, `GET /n${n} HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 9.9.${n % 250}.1\r\n\r\n`);
  let b2;
  try {
    a.stop(true);
    for (let i = 0; i < 6; i++) expect(await hit(i)).toContain("200"); // failover, no errors seen by clients
    const bPort = b.port;
    b.stop(true);
    expect(await hit(100)).toContain("502");
    b2 = mk(bPort);
    await Bun.sleep(2600); // health poll interval is 2s
    expect(await hit(101)).toContain("200");
  } finally { proxy.stop(); a.stop(true); b.stop(true); b2?.stop(true); }
}, 20000);

test("slow POST: a body that stops arriving is dropped by the body timeout", async () => {
  const backend = Bun.serve({ port: 0, fetch: (r) => (new URL(r.url).pathname === "/healthz" ? new Response("ok") : new Response("hello")) });
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: config.detector, metrics, db, protect: () => false });
  const cfg = { ...config, proxyPort: 0, bodyTimeoutMs: 150, upstreams: [`127.0.0.1:${backend.port}`] };
  const proxy = startProxy({ cfg, detector, metrics, writer: createRequestWriter(db), log: () => {} });
  try {
    await raw(proxy.port, "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabc");
    expect(metrics.counters.slow).toBe(1);
  } finally { proxy.stop(); backend.stop(true); }
}, 10000);

test("HEAD responses carry the backend's content-length and no body", async () => {
  const s = stack(0, () => new Response("0123456789"));
  try {
    const out = await raw(s.port, "HEAD /h HTTP/1.1\r\nHost: x\r\n\r\n");
    expect(out.toLowerCase()).toContain("content-length: 10");
    expect(out.endsWith("\r\n\r\n")).toBe(true);
  } finally { s.stop(); }
});

test("hostile request shapes never take the backend out of rotation (bad method, control chars, duplicate/garbage content-length, TE)", async () => {
  const s = stack(0, () => new Response("hello"));
  try {
    const expectStatus = async (req, code) => expect(await raw(s.port, req)).toContain(` ${code} `);
    await expectStatus("TRACE / HTTP/1.1\r\nHost: x\r\n\r\n", 405);
    await expectStatus("G@T / HTTP/1.1\r\nHost: x\r\n\r\n", 405);
    await expectStatus("GET / HTTP/1.1\r\nHost: x\r\nX-A: a\nb\r\n\r\n", 400);
    await expectStatus("GET / HTTP/1.1\r\nHost: x\r\nX-A: a\x00b\r\n\r\n", 400);
    await expectStatus("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc", 400);
    await expectStatus("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1e3\r\n\r\nabc", 400);
    await expectStatus("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 501);
    expect(s.proxy.upstreams[0].healthy).toBe(true);
    await expectStatus("GET /ok HTTP/1.1\r\nHost: x\r\n\r\n", 200);
  } finally { s.stop(); }
});

test("a slow backend answer does not demote the backend; 100 unique query strings do not fill the cache", async () => {
  const s = stack(0, async (r) => { if (new URL(r.url).pathname === "/slow") await Bun.sleep(300); return new Response("ok"); });
  try {
    await raw(s.port, "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n");
    expect(s.proxy.upstreams[0].healthy).toBe(true);
    for (let i = 0; i < 100; i++) await raw(s.port, `GET /p?x=${i} HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 5.5.${i}.1\r\n\r\n`);
    expect([...s.proxy.cache.keys()].filter((k) => k.includes("?")).length).toBe(0);
  } finally { s.stop(); }
}, 30000);

test("X-Forwarded-For is ignored unless enabled, and only the right-most untrusted valid hop is used", async () => {
  const seen = [];
  const mk = (port, extra) => {
    const backend = Bun.serve({ port: 0, fetch: (r) => (new URL(r.url).pathname === "/healthz" ? new Response("ok") : new Response(r.headers.get("x-forwarded-for"))) });
    const db = openDb(":memory:");
    const metrics = createMetrics();
    const detector = createDetector({ cfg: config.detector, metrics, db, protect: () => false });
    const cfg = { ...config, proxyPort: port, upstreams: [`127.0.0.1:${backend.port}`], ...extra };
    const proxy = startProxy({ cfg, detector, metrics, writer: createRequestWriter(db), log: () => {} });
    return { port: proxy.port, stop() { proxy.stop(); backend.stop(true); } };
  };
  const off = mk(0, { trustXff: false }), on = mk(0, { trustXff: true, trustedProxies: ["10.0.0.9", "127.0.0.1"] });
  try {
    const body = (o) => o.split("\r\n\r\n")[1];
    expect(body(await raw(off.port, "GET /a HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 1.2.3.4\r\n\r\n"))).toBe("127.0.0.1");
    expect(body(await raw(on.port, "GET /b HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 6.6.6.6, 1.2.3.4, 10.0.0.9\r\n\r\n"))).toBe("1.2.3.4");
    expect(body(await raw(on.port, "GET /c HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: not-an-ip\r\n\r\n"))).toBe("127.0.0.1");
  } finally { off.stop(); on.stop(); }
}, 15000);

test("concurrent identical cache misses share one backend call", async () => {
  let calls = 0;
  const s = stack(0, async () => { calls++; await Bun.sleep(150); return new Response("ok"); });
  try {
    const outs = await Promise.all(Array.from({ length: 10 }, (_, i) => raw(s.port, `GET /same HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 8.8.${i}.1\r\n\r\n`)));
    expect(outs.every((o) => o.includes("200"))).toBe(true);
    expect(calls).toBe(1);
  } finally { s.stop(); }
}, 15000);

test("request head split across many tiny chunks (including inside the CRLFCRLF) is parsed once complete", async () => {
  const s = stack(0, () => new Response("hello"));
  try {
    let out = "";
    await new Promise((resolve) => {
      Bun.connect({ hostname: "127.0.0.1", port: s.port, socket: {
        async open(sock) { for (const c of "GET /ok HTTP/1.1\r\nHost: x\r\n\r\n") { sock.write(c); await Bun.sleep(2); } },
        data(_x, d) { out += new TextDecoder().decode(d); },
        close: resolve, error: resolve,
      } });
      setTimeout(resolve, 3000);
    });
    expect(out).toContain("200");
  } finally { s.stop(); }
}, 10000);

test("shield health endpoint reports backend state without touching the backend or the detector", async () => {
  const s = stack(0, () => new Response("hello"));
  try {
    const out = await raw(s.port, "GET /__shield/healthz HTTP/1.1\r\nHost: x\r\n\r\n");
    expect(out).toContain("200");
    expect(out).toContain('"backendsUp":1');
    s.backend.stop(true); // really down, so the background poll cannot flip the flag back
    s.proxy.upstreams[0].healthy = false;
    expect(await raw(s.port, "GET /__shield/healthz HTTP/1.1\r\nHost: x\r\n\r\n")).toContain("503");
  } finally { s.stop(); }
});

test("X-Forwarded-For trust rules: untrusted peers cannot name a client when proxies are configured, CIDR proxies are skipped, loopback and junk are refused", async () => {
  const mk2 = (extra) => {
    const backend = Bun.serve({ port: 0, fetch: (r) => (new URL(r.url).pathname === "/healthz" ? new Response("ok") : new Response(r.headers.get("x-forwarded-for"))) });
    const db = openDb(":memory:");
    const metrics = createMetrics();
    const detector = createDetector({ cfg: config.detector, metrics, db, protect: () => false });
    const proxy = startProxy({ cfg: { ...config, proxyPort: 0, upstreams: [`127.0.0.1:${backend.port}`], ...extra }, detector, metrics, writer: createRequestWriter(db), log: () => {} });
    return { port: proxy.port, stop() { proxy.stop(); backend.stop(true); } };
  };
  const strangers = mk2({ trustXff: true, trustedProxies: ["203.0.113.0/24"] }); // our proxies are elsewhere; this caller is 127.0.0.1
  const behind = mk2({ trustXff: true, trustedProxies: ["127.0.0.1", "10.0.0.0/8"] });
  const body = (o) => o.split("\r\n\r\n")[1];
  try {
    expect(body(await raw(strangers.port, "GET /a HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 1.2.3.4\r\n\r\n"))).toBe("127.0.0.1"); // spoof attempt from an untrusted peer
    expect(body(await raw(behind.port, "GET /b HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 1.2.3.4, 10.7.7.7\r\n\r\n"))).toBe("1.2.3.4"); // 10.7.7.7 matches the CIDR, so it is skipped
    expect(body(await raw(behind.port, "GET /c HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 127.0.0.1\r\n\r\n"))).toBe("127.0.0.1"); // peer fallback, not a spoofed loopback identity
    expect(body(await raw(behind.port, "GET /d HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: ::ffff:127.0.0.1\r\n\r\n"))).toBe("127.0.0.1");
    expect(body(await raw(behind.port, "GET /e HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: ::ffff:198.51.100.4\r\n\r\n"))).toBe("198.51.100.4"); // mapped spelling normalised
  } finally { strangers.stop(); behind.stop(); }
}, 20000);

test("a global open-connection cap refuses new connections beyond it and releases slots when they close", async () => {
  const backend = Bun.serve({ port: 0, fetch: () => new Response("ok") });
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const detector = createDetector({ cfg: config.detector, metrics, db, protect: () => false });
  const proxy = startProxy({ cfg: { ...config, proxyPort: 0, maxOpenConns: 3, upstreams: [`127.0.0.1:${backend.port}`] }, detector, metrics, writer: createRequestWriter(db), log: () => {} });
  const idle = [];
  try {
    for (let i = 0; i < 3; i++) idle.push(await Bun.connect({ hostname: "127.0.0.1", port: proxy.port, socket: { data() {}, open() {}, close() {}, error() {} } }));
    await Bun.sleep(100);
    const refused = await raw(proxy.port, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); // fourth connection: dropped, no response
    expect(refused).toBe("");
    idle.forEach((s) => s.end());
    await Bun.sleep(200);
    expect(await raw(proxy.port, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")).toContain("200"); // slots came back
  } finally { proxy.stop(); backend.stop(true); }
}, 20000);
