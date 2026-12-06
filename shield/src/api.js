import { join, normalize, sep } from "node:path";
import { timingSafeEqual } from "node:crypto";
import { isPrivateIp, normalizeIp } from "./rules.js";
import { locate, geoLoaded } from "./geo.js";

const STATIC_DIR = join(import.meta.dir, "../../dashboard");
export { isPrivateIp }; // moved to rules.js (the proxy needs it too); re-exported for existing importers

/** Query-string number, clamped: unbounded values let one request exhaust memory or dump a whole table. */
const clampInt = (v, def, min, max) => Math.min(max, Math.max(min, Number.isFinite(Number(v)) && v !== null && v !== "" ? Math.trunc(Number(v)) : def));
const json = (data, init) => Response.json(data, { headers: { "cache-control": "no-store" }, ...init });

/** Dashboard server: JSON API, Server-Sent-Events stream and static files, on its own port. */
export function startApi({ cfg, db, metrics, detector, proxy, sites = proxy.sites, peers = null, alerts = null, budget = null, policy = null, getMl = () => null, log }) {
  const startedAt = Date.now();
  const q = {
    incidents: db.query("SELECT * FROM incidents ORDER BY id DESC LIMIT 20"),
    blocks: db.query("SELECT * FROM blocks ORDER BY id DESC LIMIT 50"),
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

  // The report scans request rows (millions under load), so it is built at most every 30 s however often it is opened.
  let reportCache = { at: 0, hours: 0, body: null };
  function report(hours) {
    if (reportCache.body && reportCache.hours === hours && Date.now() - reportCache.at < 30000) return reportCache.body;
    const now = Date.now(), since = now - hours * 3600000;
    const rows = db.query("SELECT * FROM incidents ORDER BY id DESC LIMIT 100").all();
    const blockQ = db.query("SELECT ip, rule, detail, created_at, ttl_ms, strikes, released_at FROM blocks WHERE created_at BETWEEN ? AND ? ORDER BY created_at LIMIT 300");
    const trafficQ = db.query("SELECT COUNT(*) AS n, COALESCE(SUM(verdict != 'allow'), 0) AS blocked FROM requests WHERE ts BETWEEN ? AND ?");
    const incidents = rows.map((i) => {
      const from = i.started_at - 5000, to = (i.ended_at ?? now) + 5000;
      const blocks = blockQ.all(from, to).map((b) => ({ ...b, geo: locate(b.ip) }));
      const byRule = {};
      for (const b of blocks) byRule[b.rule] = (byRule[b.rule] ?? 0) + 1;
      const t = trafficQ.get(from, to);
      return { ...i, open: i.ended_at == null, durationMs: (i.ended_at ?? now) - i.started_at, blocks, blocksByRule: byRule, requests: t.n, blockedRequests: t.blocked, requestsKept: t.n > 0 };
    });
    const closed = incidents.filter((i) => i.recovery_ms != null && i.recovery_ms < 3600000), avg = (a) => (a.length ? a.reduce((x, y) => x + y, 0) / a.length : 0);
    const totals = db.query("SELECT COUNT(*) AS n, COALESCE(SUM(verdict != 'allow'), 0) AS blocked FROM requests").get();
    const body = {
      generatedAt: now, hours, retention: { requestHours: cfg.retentionHours, incidentDays: cfg.reportRetentionDays },
      totals: { requestsLogged: totals.n, blocked: totals.blocked, incidents: incidents.length, avgDetectMs: avg(incidents.filter((i) => i.ttd_ms != null).map((i) => i.ttd_ms)), avgRecoveryMs: avg(closed.map((i) => i.recovery_ms)), worstRecoveryMs: Math.max(0, ...closed.map((i) => i.recovery_ms)), peakRps: Math.max(0, ...incidents.map((i) => i.peak_rps ?? 0)) },
      byRule: db.query("SELECT rule, COUNT(*) AS n FROM blocks GROUP BY rule ORDER BY n DESC").all(),
      traffic: db.query("SELECT ts / 60000 * 60000 AS t, COUNT(*) AS n, COALESCE(SUM(verdict != 'allow'), 0) AS blocked FROM requests WHERE ts > ? GROUP BY ts / 60000 ORDER BY t").all(since),
      incidents,
    };
    reportCache = { at: now, hours, body };
    return body;
  }
  const csvCell = (v) => { const t = String(v ?? ""); return /^[=+\-@\t\r]/.test(t) ? `"'${t.replace(/"/g, '""')}"` : /[",\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t; }; // a leading = + - @ would run as a formula in a spreadsheet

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
      alerts: !!alerts?.enabled,
      budget: budget?.capGb ? { usedGb: budget.usedGb, capGb: budget.capGb, paused: budget.paused } : null,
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
      if (p === "/api/report") return json(report(clampInt(url.searchParams.get("hours"), 6, 1, 168)));
      if (p === "/api/report.csv") {
        const cols = ["id", "type", "started_at", "detected_at", "ended_at", "ttd_ms", "recovery_ms", "peak_rps", "blocked_ips", "requests", "blockedRequests"];
        const body = [cols.join(","), ...report(6).incidents.map((i) => cols.map((c) => csvCell(["started_at", "detected_at", "ended_at"].includes(c) && i[c] ? new Date(i[c]).toISOString() : i[c])).join(","))].join("\n");
        return new Response(body + "\n", { headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": 'attachment; filename="incidents.csv"', "cache-control": "no-store" } });
      }
      if (p === "/api/policy" && req.method === "GET") return json(policy?.list() ?? { paths: [], countries: [], geoActive: false });
      if (p === "/api/policy" && (req.method === "POST" || req.method === "DELETE") && policy) {
        const body = req.method === "POST" ? await req.json().catch(() => null) : { kind: url.searchParams.get("kind"), value: url.searchParams.get("value") };
        const kind = body?.kind === "path" ? "Path" : body?.kind === "country" ? "Country" : null;
        if (!kind) return json({ error: "kind must be path or country" }, { status: 400 });
        try { return json(req.method === "POST" ? policy["add" + kind](body.value) : { ok: policy["remove" + kind](body.value) }); } catch (e) { return json({ error: String(e.message) }, { status: 400 }); }
      }
      if (p === "/api/requests") { // raw client log, filterable and paged (newest first): control access only
        if (!controlOk()) return json({ error: "forbidden" }, { status: 403 });
        const sp = url.searchParams, where = [], args = [];
        const f = (k) => (sp.get(k) ?? "").trim().slice(0, 200);
        if (f("ip")) { where.push("ip = ?"); args.push(normalizeIp(f("ip"))); }
        if (f("host")) { where.push("host = ?"); args.push(f("host").toLowerCase()); }
        if (f("path")) { where.push("instr(lower(path), ?) > 0"); args.push(f("path").toLowerCase()); }
        if (["allow", "block", "limit"].includes(f("verdict"))) { where.push("verdict = ?"); args.push(f("verdict")); }
        if (f("verdict") === "refused") where.push("verdict != 'allow'");
        if (f("before")) { where.push("id < ?"); args.push(clampInt(f("before"), 0, 0, Number.MAX_SAFE_INTEGER)); }
        args.push(clampInt(sp.get("limit"), 100, 1, 500));
        return json(db.query(`SELECT id, ts, ip, method, host, path, ua, status, latency_ms, verdict, rule, ml_score FROM requests ${where.length ? "WHERE " + where.join(" AND ") : ""} ORDER BY id DESC LIMIT ?`).all(...args));
      }
      if (p === "/api/clients") { // who is sending traffic right now: one row per client address
        if (!controlOk()) return json({ error: "forbidden" }, { status: 403 });
        const mins = clampInt(url.searchParams.get("minutes"), 15, 1, 360);
        const rows = db.query("SELECT ip, COUNT(*) AS requests, SUM(verdict != 'allow') AS refused, MIN(ts) AS first, MAX(ts) AS last, COUNT(DISTINCT path) AS paths, MAX(ua) AS ua FROM requests WHERE ts > ? GROUP BY ip ORDER BY requests DESC LIMIT 100").all(Date.now() - mins * 60000);
        return json(rows.map((r) => ({ ...r, blocked: detector.isBlocked(r.ip), trusted: detector.allowed(r.ip), geo: locate(r.ip) })));
      }
      if (p === "/api/info") {
        const host = req.headers.get("host")?.split(":")[0] ?? "localhost";
        return json({ host, proxyPort: cfg.proxyPort, dashboardPort: cfg.dashboardPort, server: cfg.serverLocation, publicHost: cfg.publicHost, geo: geoLoaded(), trustXff: cfg.trustXff, ...(controlOk() ? { limits: cfg.detector } : {}) }); // exact thresholds only for operators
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
        try {
          const added = await sites.add(body?.host, body?.origins);
          // look at the origin the way the shield will, so a login wall or a redirect loop is reported now, not discovered by the first visitor
          const probe = await fetch(added.origins[0] + "/", { redirect: "manual", signal: AbortSignal.timeout(4000) }).catch(() => null);
          return json({ ...added, originStatus: probe?.status ?? null, originRedirect: probe?.headers.get("location") ?? null });
        } catch (e) { return json({ error: String(e.message) }, { status: 400 }); }
      }
      if (p === "/api/sites" && req.method === "DELETE") return json({ ok: sites.remove(url.searchParams.get("host") ?? "") });
      if (p === "/api/unblock" && req.method === "POST") {
        const body = await req.json().catch(() => null);
        if (typeof body?.ip !== "string") return json({ error: "expected {\"ip\": string}" }, { status: 400 });
        return json({ ok: detector.unblock(body.ip, "manual") });
      }
      if (p === "/api/block" && req.method === "POST") {
        const body = await req.json().catch(() => null);
        if (isPrivateIp(normalizeIp(String(body?.ip ?? "")))) return json({ error: "private and loopback addresses cannot be blocked (they are the platform's own proxies)" }, { status: 400 });
        try { return json({ ok: true, ...detector.manualBlock(body?.ip, body?.minutes, body?.note) }); } catch (e) { return json({ error: String(e.message) }, { status: 400 }); }
      }
      if (p === "/api/trusted" && req.method === "GET") return json(detector.trusted());
      if (p === "/api/trusted" && req.method === "POST") {
        const body = await req.json().catch(() => null);
        try { return json(detector.trust(body?.entry)); } catch (e) { return json({ error: String(e.message) }, { status: 400 }); }
      }
      if (p === "/api/trusted" && req.method === "DELETE") return json({ ok: detector.untrust(url.searchParams.get("entry") ?? "") });
      if (p === "/api/alerts/test" && req.method === "POST") return json(alerts?.enabled ? { ok: await alerts.test() } : { error: "ALERT_WEBHOOK_URL is not set" }, { status: alerts?.enabled ? 200 : 400 });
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
