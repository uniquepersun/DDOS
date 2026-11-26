import { locate } from "./geo.js";

/**
 * Detection engine. `check()` is called for every request and returns a verdict; `tick()` runs once a
 * second for housekeeping (expiring blocks, switching mode, closing incidents).
 * Time is injected so tests can drive it with a fake clock.
 */
export function createDetector({ cfg, metrics, db, now = () => Date.now(), onBlock = () => {}, onUnblock = () => {}, allowlist = [] }) {
  const win = new Map(); // ip -> { times: number[] }
  const blocks = new Map(); // ip -> { rule, detail, createdAt, expiresAt, ttlMs, strikes, id }
  const strikes = new Map(); // ip -> past block count (drives escalating TTL)
  const slowHits = new Map(); // ip -> timestamps of timed-out (slowloris / slow POST) connections
  const allow = new Set(allowlist);
  const state = { mode: "normal", incident: null, lastTrigger: 0 };

  const qInsertBlock = db.query("INSERT INTO blocks (ip, rule, detail, created_at, expires_at, ttl_ms, strikes) VALUES (?,?,?,?,?,?,?)");
  const qReleaseBlock = db.query("UPDATE blocks SET released_at = ? WHERE id = ?");
  const qInsertIncident = db.query("INSERT INTO incidents (type, started_at) VALUES (?, ?)");
  const qUpdateIncident = db.query(
    "UPDATE incidents SET type=?, detected_at=?, ended_at=?, ttd_ms=?, recovery_ms=?, peak_rps=?, blocked_ips=? WHERE id=?",
  );

  function openIncident(rule, firstSeen) {
    const t = now();
    if (!state.incident) {
      const { lastInsertRowid } = qInsertIncident.run(rule, firstSeen ?? t);
      state.incident = { id: Number(lastInsertRowid), types: new Set(), startedAt: firstSeen ?? t, detectedAt: t, peakRps: 0, blockedIps: new Set() };
      metrics.emit({ kind: "incident_open", rule });
    }
    state.incident.types.add(rule);
    state.lastTrigger = t;
    saveIncident();
  }

  function saveIncident(endedAt = null) {
    const i = state.incident;
    if (!i) return;
    qUpdateIncident.run(
      [...i.types].join("+"), i.detectedAt, endedAt, i.detectedAt - i.startedAt,
      endedAt ? endedAt - state.lastTrigger : null, i.peakRps, i.blockedIps.size, i.id,
    );
  }

  function setMode(mode) {
    if (state.mode === mode) return;
    state.mode = mode;
    metrics.emit({ kind: "mode", mode });
  }

  function block(ip, rule, detail, firstSeen) {
    const t = now();
    const n = (strikes.get(ip) ?? 0) + 1;
    strikes.set(ip, n);
    const ttlMs = Math.min(cfg.blockTtlMs * 2 ** (n - 1), cfg.maxBlockTtlMs);
    const { lastInsertRowid } = qInsertBlock.run(ip, rule, detail, t, t + ttlMs, ttlMs, n);
    blocks.set(ip, { id: Number(lastInsertRowid), ip, rule, detail, createdAt: t, expiresAt: t + ttlMs, ttlMs, strikes: n });
    openIncident(rule, firstSeen);
    state.incident.blockedIps.add(ip);
    metrics.emit({ kind: "block", ip, rule, detail, ttlMs, strikes: n, geo: locate(ip) });
    onBlock(ip, ttlMs);
    // several simultaneous offenders means a distributed attack: tighten limits for everyone
    if ([...blocks.values()].filter((b) => t - b.createdAt < cfg.windowMs).length >= 3) setMode("under_attack");
  }

  function unblock(ip, reason = "expired") {
    const b = blocks.get(ip);
    if (!b) return false;
    blocks.delete(ip);
    qReleaseBlock.run(now(), b.id);
    metrics.emit({ kind: "unblock", ip, reason });
    onUnblock(ip);
    return true;
  }

  return {
    state,
    blocks: () => [...blocks.values()],
    isBlocked: (ip) => blocks.has(ip),
    unblock,
    allowed: (ip) => allow.has(ip),

    /** A connection from `ip` timed out while sending headers/body. Repeated timeouts => slow attack. */
    slow(ip, kind) {
      if (allow.has(ip) || blocks.has(ip)) return;
      const t = now();
      const hits = (slowHits.get(ip) ?? []).filter((x) => x > t - 30000);
      hits.push(t);
      slowHits.set(ip, hits);
      if (hits.length >= 3) block(ip, kind, `${hits.length} connections stalled in 30s`, hits[0]);
    },

    /** Too many simultaneously open connections from one address. */
    connFlood(ip, open) {
      if (allow.has(ip) || blocks.has(ip)) return;
      block(ip, "conn_flood", `${open} open connections (limit ${cfg.maxConnsPerIp})`, now());
    },

    /** Records a request and decides what to do with it. */
    check({ ip, path, ua }) {
      if (allow.has(ip)) return { action: "allow" };
      if (blocks.has(ip)) return { action: "block", rule: blocks.get(ip).rule };
      const t = now();
      let w = win.get(ip);
      if (!w) win.set(ip, (w = { times: [] }));
      w.times.push(t);
      while (w.times[0] < t - cfg.windowMs) w.times.shift();

      if (w.times.length > cfg.ipLimit) {
        block(ip, "ip_rate", `${w.times.length} requests in ${cfg.windowMs / 1000}s (limit ${cfg.ipLimit})`, w.times[0]);
        return { action: "block", rule: "ip_rate" };
      }
      if (state.mode === "under_attack" && w.times.length > cfg.softLimit) return { action: "limit", rule: "soft_limit" };
      return { action: "allow" };
    },

    tick() {
      const t = now();
      for (const [ip, b] of blocks) if (b.expiresAt <= t) unblock(ip);
      for (const [ip, w] of win) {
        while (w.times[0] < t - cfg.windowMs) w.times.shift();
        if (!w.times.length) win.delete(ip);
      }
      const rps = metrics.rps(3);
      if (state.incident) state.incident.peakRps = Math.max(state.incident.peakRps, rps);
      if (rps > cfg.globalRps) openIncident("global_surge");
      if (rps > cfg.globalRps) setMode("under_attack");
      // recovery: nothing triggered for calmMs and no active blocks -> leave attack mode, close incident
      if (state.incident && t - state.lastTrigger > cfg.calmMs && !blocks.size) {
        setMode("normal");
        saveIncident(t);
        metrics.emit({ kind: "incident_close", recoveryMs: t - state.lastTrigger, ttdMs: state.incident.detectedAt - state.incident.startedAt });
        state.incident = null;
      }
    },
  };
}
