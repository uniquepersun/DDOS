import { join, normalize, sep } from "node:path";
import { timingSafeEqual } from "node:crypto";
import { isPrivateIp } from "./rules.js";
import { locate } from "./geo.js";

const STATIC_DIR = join(import.meta.dir, "../../dashboard");
export { isPrivateIp }; // moved to rules.js (the proxy needs it too); re-exported for existing importers

/** Query-string number, clamped: unbounded values let one request exhaust memory or dump a whole table. */
const clampInt = (v, def, min, max) => Math.min(max, Math.max(min, Number.isFinite(Number(v)) && v !== null && v !== "" ? Math.trunc(Number(v)) : def));
const json = (data, init) => Response.json(data, { headers: { "cache-control": "no-store" }, ...init });

/** Dashboard server: JSON API, Server-Sent-Events stream and static files, on its own port. */
export function startApi({ cfg, db, metrics, detector, proxy, sites = proxy.sites, peers = null, getMl = () => null, log }) {
  const startedAt = Date.now();
  const q = {
    incidents: db.query("SELECT * FROM incidents ORDER BY id DESC LIMIT 20"),
    blocks: db.query("SELECT * FROM blocks ORDER BY id DESC LIMIT 50"),
    requests: db.query("SELECT ts, ip, method, path, status, latency_ms, verdict, rule, ml_score FROM requests ORDER BY id DESC LIMIT ?"),
    attackCount: db.query("SELECT COUNT(*) AS n FROM incidents"),
    flaggedCount: db.query("SELECT COUNT(DISTINCT ip) AS n FROM blocks"),
    totalLogged: db.query("SELECT COUNT(*) AS n FROM requests"),
  };

  // COUNT(*) over millions of request rows is a full scan: refresh these at most every 5 s however many clients ask
  let counts = { at: 0, attacks: 0, flagged: 0, logged: 0 };
  function cachedCounts() {
    if (Date.now() - counts.at > 5000) counts = { at: Date.now(), attacks: q.attackCount.get().n, flagged: q.flaggedCount.get().n, logged: q.totalLogged.get().n };
    return counts;
  }
  let sseClients = 0;

  function snapshot() {
    const c = cachedCounts();
    const inc = detector.state.incident;
    return {
      now: Date.now(),
      uptimeMs: Date.now() - startedAt,
      counters: metrics.counters,
      rps: metrics.rps(3),
      latency: metrics.latencyStats(),
      mode: detector.state.mode,
      incident: inc ? { id: inc.id, types: [...inc.types], startedAt: inc.startedAt, blockedIps: inc.blockedIps.size, peakRps: inc.peakRps } : null,
      surgePaths: detector.state.surgePaths,
      activeBlocks: detector.blocks().length,
      uniqueAttacks: c.attacks,
      flaggedIps: c.flagged,
      totalLogged: c.logged,
      upstreams: proxy.upstreams.map((u) => ({ addr: u.addr, healthy: u.healthy })),
      sites: sites?.list().length ?? 0,
      peers: peers ? { seen: peers.state.peersSeen, lastSync: peers.state.lastSync, errors: peers.state.errors } : null,
      ml: getMl(),
    };
  }

  async function staticFile(pathname) {
    const rel = pathname === "/" ? "index.html" : pathname === "/attack" ? "attack.html" : pathname.slice(1);
    const full = normalize(join(STATIC_DIR, rel));
    if (!full.startsWith(STATIC_DIR + sep)) return new Response("forbidden", { status: 403 });
    const f = Bun.file(full);
    return (await f.exists()) ? new Response(f) : new Response("not found", { status: 404 });
  }

  function stream(req) {
    if (sseClients >= 20) return new Response("too many dashboard streams\n", { status: 503 });
    sseClients++;
    let unsub, timer, flush, closed = false;
    const body = new ReadableStream({
      start(controller) {
        const enc = new TextEncoder();
        const send = (event, data) => controller.desiredSize > 0 && controller.enqueue(enc.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
        send("snapshot", { ...snapshot(), series: metrics.seriesLast(120), recent: metrics.recent(80) });
        let batch = [];
        unsub = metrics.subscribe((e) => {
          if (batch.length < 200) batch.push(e); // cap per flush so a flood cannot flood the browser
        });
        flush = setInterval(() => {
          if (batch.length) {
            send("events", batch);
            batch = [];
          }
        }, 250);
        timer = setInterval(() => send("stats", { ...snapshot(), series: metrics.seriesLast(2) }), 1000);
        req.signal.addEventListener("abort", () => this.cancel());
      },
      cancel() {
        if (!closed) { closed = true; sseClients--; }
        unsub?.();
        clearInterval(timer);
        clearInterval(flush);
      },
    });
    return new Response(body, { headers: { "content-type": "text/event-stream", "cache-control": "no-store", connection: "keep-alive" } });
  }

  const server = Bun.serve({
    port: cfg.dashboardPort,
    hostname: cfg.dashboardHost,
    idleTimeout: 0,
    async fetch(req, srv) {
      const url = new URL(req.url);
      const p = url.pathname;
      const peer = srv.requestIP(req)?.address ?? "";
      const given = req.headers.get("x-token");
      // control: the custom header (a cross-site form cannot send it) plus either the configured token or a private-network caller
      const controlOk = () => given !== null && (cfg.dashboardToken ? (given.length === cfg.dashboardToken.length && timingSafeEqual(Buffer.from(given), Buffer.from(cfg.dashboardToken))) : isPrivateIp(peer));
      // reading the dashboard data: private/loopback callers, or anyone with the token. A dashboard port reachable from the internet no longer leaks client addresses.
      const readOk = () => isPrivateIp(peer) || (cfg.dashboardToken !== "" && given !== null && given.length === cfg.dashboardToken.length && timingSafeEqual(Buffer.from(given), Buffer.from(cfg.dashboardToken)));
      if (req.method === "GET" && p.startsWith("/api/") && p !== "/api/allow" && !readOk()) return json({ error: "forbidden" }, { status: 403 });
      if (p === "/api/stats") return json(snapshot());
      if (p === "/api/series") return json(metrics.seriesLast(clampInt(url.searchParams.get("n"), 120, 1, 180)));
      if (p === "/api/stream") return stream(req);
      if (p === "/api/blocks") return json({ active: detector.blocks().map(({ vec, ...b }) => ({ ...b, geo: locate(b.ip) })), history: q.blocks.all() });
      if (p === "/api/incidents") return json(q.incidents.all());
      if (p === "/api/requests") return controlOk() ? json(q.requests.all(clampInt(url.searchParams.get("limit"), 100, 1, 500))) : json({ error: "forbidden" }, { status: 403 }); // raw client log: control access only
      if (p === "/api/info") {
        const host = req.headers.get("host")?.split(":")[0] ?? "localhost";
        return json({ host, proxyPort: cfg.proxyPort, dashboardPort: cfg.dashboardPort, server: cfg.serverLocation, trustXff: cfg.trustXff, ...(controlOk() ? { limits: cfg.detector } : {}) }); // exact thresholds only for operators
      }
      if (req.method !== "GET" && req.method !== "HEAD" && p.startsWith("/api/")) {
        // control endpoints: token when DASHBOARD_TOKEN is set, otherwise private/loopback addresses only
        // a custom header makes a cross-site form/no-cors request impossible (it would need a CORS preflight we never grant)
        const ok = controlOk();
        if (!ok) return json({ error: "forbidden" }, { status: 403 });
      }
      // Caddy on-demand TLS asks here before it requests a certificate, so only registered domains can trigger issuance
      if (p === "/api/allow") return new Response(null, { status: (isPrivateIp(peer) || readOk()) && sites?.has(url.searchParams.get("domain") ?? "") ? 200 : 404 }); // answers only to the TLS helper next to us, not to the internet
      if (p === "/api/sync") return peers && controlOk() ? json(peers.payload()) : json({ error: "forbidden" }, { status: 403 }); // peers only: it carries origins
      if (p === "/api/sites" && req.method === "GET") {
        // origins are the secret a protection service keeps: show them only to a caller who passes the control check
        const full = controlOk();
        const stats = metrics.siteStats();
        return json(sites.list().map((s) => ({ host: s.host, origins: full ? s.origins : s.origins.length, healthy: s.origins.filter((o) => o.healthy).length, requests: stats[s.host]?.total ?? 0, blocked: stats[s.host]?.blocked ?? 0 })));
      }
      if (p === "/api/sites" && req.method === "POST") {
        const body = await req.json().catch(() => null);
        try { return json(await sites.add(body?.host, body?.origins)); } catch (e) { return json({ error: String(e.message) }, { status: 400 }); }
      }
      if (p === "/api/sites" && req.method === "DELETE") return json({ ok: sites.remove(url.searchParams.get("host") ?? "") });
      if (p === "/api/unblock" && req.method === "POST") {
        const body = await req.json().catch(() => null);
        if (typeof body?.ip !== "string") return json({ error: "expected {\"ip\": string}" }, { status: 400 });
        return json({ ok: detector.unblock(body.ip, "manual") });
      }
      if (p === "/api/reset" && req.method === "POST") {
        detector.reset();
        return json({ ok: true });
      }
      return staticFile(p);
    },
  });
  log("info", "dashboard listening", { port: cfg.dashboardPort });
  return { port: server.port, stop: () => server.stop(true) };
}
