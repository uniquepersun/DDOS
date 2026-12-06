import { locate } from "./geo.js";
import { features } from "./ml.js";
import { isIP } from "node:net";
import { normalizeIp, subnetOf, topShare, ewma, periodicSpike, gapCv, compileAllowlist, isLoopback } from "./rules.js";

/**
 * Detection engine. `check()` is called for every request and returns a verdict; `tick()` runs once a
 * second for housekeeping (expiring blocks, switching mode, closing incidents).
 * Time is injected so tests can drive it with a fake clock.
 */
export function createDetector({ cfg, metrics, db, now = () => Date.now(), onBlock = () => {}, onUnblock = () => {}, allowlist = [], ml = null, protect = isLoopback }) {
  const win = new Map(); // ip -> { times, reqs, ua, fp }: fp is the browser fingerprint (UA + Accept-Language + Accept + header names)
  const blocks = new Map(); // ip -> { rule, detail, createdAt, expiresAt, ttlMs, strikes, id }
  const strikes = new Map(); // ip -> { n, last }: past block count (drives escalating TTL), decays after quiet time
  const slowHits = new Map(); // ip -> timestamps of timed-out (slowloris / slow POST) connections
  // never judge or block: the allowlist (IPs or IPv4 CIDRs) and our own loopback address (blocking it would cut off the proxy itself)
  const listed = compileAllowlist(allowlist);
  const limitOnly = compileAllowlist(cfg.limitOnly); // trusted-but-not-immune hosts (e.g. internal services): throttled, never blocked
  let trustedList = [], trustedMatch = () => false; // addresses an operator trusted at runtime (persisted)
  const allow = { has: (ip) => protect(ip) || listed(ip) || trustedMatch(ip) };
  const baseline = new Map(); // path -> EWMA of requests per window in normal times
  const state = { mode: "normal", incident: null, lastTrigger: 0, surgePaths: [], periodic: null };
  const surgeAnnounced = new Set();
  const calmSeen = new Map(); // ip -> last time sampled as normal
  const surgeLabelled = new Set(); // ips already used as positive examples in the current surge
  let tickN = 0;
  const released = new Map(); // ip -> time an operator released it (propagated to peers so an unblock is not undone by a sync)
  const recentBlocks = []; // block timestamps within one window (O(1) "several offenders at once" check)
  let learnBudget = 200;
  // time-of-day baseline: smoothed requests/s for each local hour, persisted so a restart does not forget what "normal at 3am" is
  const hourly = Array.from({ length: 24 }, () => ({ rps: 0, n: 0 }));
  try {
    const saved = db.query("SELECT value FROM settings WHERE key = 'hourly_baseline'").get();
    if (saved) JSON.parse(saved.value).forEach((h, i) => h && Number.isFinite(h.rps) && (hourly[i] = h));
  } catch {} // corrupt or missing: start cold
  const qSaveHourly = db.query("INSERT INTO settings (key, value, updated_at) VALUES ('hourly_baseline', ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at");
  const coarse = []; // requests per 10 s for the last hour: long-period (e.g. every 10 minutes) spike detection
  let lastCount = 0, lastOddAlert = 0, lastLongAlert = 0;
  let lastPeriodicAlert = 0;

  const qInsertBlock = db.query("INSERT INTO blocks (ip, rule, detail, created_at, expires_at, ttl_ms, strikes) VALUES (?,?,?,?,?,?,?)");
  const qReleaseBlock = db.query("UPDATE blocks SET released_at = ? WHERE id = ?");
  const qInsertIncident = db.query("INSERT INTO incidents (type, started_at) VALUES (?, ?)");
  const qUpdateIncident = db.query(
    "UPDATE incidents SET type=?, detected_at=?, ended_at=?, ttd_ms=?, recovery_ms=?, peak_rps=?, blocked_ips=? WHERE id=?",
  );

  function trim(w, t) {
    while (w.times.length && w.times[0] < t - cfg.windowMs) {
      w.times.shift();
      w.reqs.shift();
    }
  }

  const pathCounts = (w) => {
    const m = new Map();
    for (const p of w.reqs) m.set(p, (m.get(p) ?? 0) + 1);
    return m;
  };

  /** Rules that look across many clients at once. Run every tick. */
  function crossClientRules(t) {
    // 1) a /24 (IP range) sending far more than a normal client population would
    const subnets = new Map();
    for (const [ip, w] of win) {
      if (blocks.has(ip) || allow.has(ip)) continue;
      const k = subnetOf(ip);
      const s = subnets.get(k) ?? { total: 0, ips: [] };
      s.total += w.times.length;
      s.ips.push(ip);
      subnets.set(k, s);
    }
    for (const [net, s] of subnets) {
      if (s.total > cfg.subnetLimit && s.ips.length >= 3) {
        for (const ip of s.ips) if (win.get(ip).times.length >= (s.ips.length >= 20 ? 2 : 5)) block(ip, "subnet_rate", `${net}: ${s.total} requests from ${s.ips.length} hosts in window`, win.get(ip).times[0]);
      }
    }

    // 3) sudden surge on a single endpoint compared with what that endpoint normally gets
    const perPath = new Map();
    for (const [ip, w] of win) for (const p of w.reqs) {
      const e = perPath.get(p) ?? { n: 0, ips: new Set() };
      e.n++;
      e.ips.add(ip);
      perPath.set(p, e);
    }
    state.surgePaths = [];
    if (!state.incident) surgeLabelled.clear();
    for (const [path, e] of perPath) {
      const base = baseline.get(path) ?? 0;
      if (e.n > Math.max(cfg.surgeMin, cfg.surgeFactor * base) && e.ips.size >= 3) {
        state.surgePaths.push({ path, count: e.n, baseline: Math.round(base), ips: e.ips.size });
        // novel attack: no rule blocked these clients, but they are the heavy hitters of a confirmed surge.
        // Label them as attackers once so the model learns this shape (needs 10+ hits so a flash crowd of one-page visitors is not labelled)
        if (ml) for (const [ip, w] of win) {
          if (blocks.has(ip) || allow.has(ip) || surgeLabelled.has(ip)) continue;
          const onPath = w.reqs.filter((x) => x === path).length;
          if (onPath >= 10 && onPath / w.reqs.length >= 0.8) { surgeLabelled.add(ip); ml.learn(ip, features(w.times, w.reqs, cfg), 1, "surge"); }
        }
        openIncident("endpoint_surge");
        setMode("under_attack");
        if (!surgeAnnounced.has(path)) {
          surgeAnnounced.add(path);
          metrics.emit({ kind: "alert", rule: "endpoint_surge", detail: `${path}: ${e.n} requests/window from ${e.ips.size} hosts (normal ~${Math.round(base)})` });
        }
      } else {
        surgeAnnounced.delete(path);
        if (state.mode === "normal") {
          // only learn from calm traffic, and let the baseline climb at most 1.5x+5 per tick so a slow ramp cannot teach it a flood
          baseline.delete(path); // re-inserting refreshes its place, so eviction drops the least recently seen path, not a busy one
          baseline.set(path, ewma(base || undefined, base ? Math.min(e.n, base * 1.5 + 5) : e.n));
          if (baseline.size > 2000) baseline.delete(baseline.keys().next().value); // unique-path spray must not grow memory forever
        }
      }
    }

    // 2) many hosts with the same browser fingerprint all hammering (mostly) the same URL. A group of fpMinIps hosts needs 10 requests
    //    each; a very wide group (fpWideIps hosts) is judged on 5 each, which is how a low-rate botnet hides under a per-host floor.
    const profiles = new Map();
    for (const [ip, w] of win) {
      if (blocks.has(ip) || allow.has(ip) || w.times.length < 5) continue;
      const key = w.fp ?? w.ua;
      const p = profiles.get(key) ?? { total: 0, hosts: [], paths: new Map() };
      p.total += w.times.length;
      p.hosts.push({ ip, n: w.times.length });
      for (const [path, n] of pathCounts(w)) p.paths.set(path, (p.paths.get(path) ?? 0) + n);
      profiles.set(key, p);
    }
    for (const [fp, p] of profiles) {
      const wide = p.hosts.length >= cfg.fpWideIps;
      const group = wide ? p.hosts : p.hosts.filter((h) => h.n >= 10);
      const total = group.reduce((a, h) => a + h.n, 0);
      if (group.length >= cfg.fpMinIps && total >= cfg.fpMinReqs && topShare(p.paths) >= 0.8) { // 80 %: a bot that sprinkles 15 % decoy pages is still one profile
        for (const h of group) block(h.ip, "botnet_profile", `${group.length} hosts share browser fingerprint "${(fp.split("|")[0] || "(none)").slice(0, 40)}" and target one endpoint`, win.get(h.ip).times[0]);
      }
    }

    // 4) a crowd of machine-regular clients: many hosts, each hitting one page at near-constant intervals.
    //    Catches floods that stay at normal volume and change user-agent per host.
    const regular = new Map(); // path -> ips
    for (const [ip, w] of win) {
      if (blocks.has(ip) || allow.has(ip) || w.times.length < cfg.regularMinReqs) continue;
      const pc = pathCounts(w);
      if (topShare(pc) < 0.9 || gapCv(w.times) > (cfg.regularMaxCv)) continue;
      const top = [...pc.entries()].sort((a, b) => b[1] - a[1])[0][0];
      regular.set(top, [...(regular.get(top) ?? []), ip]);
    }
    for (const [path, ips] of regular) {
      if (ips.length >= (cfg.regularMinIps))
        for (const ip of ips) block(ip, "regular_botnet", `${ips.length} hosts hit ${path} at machine-regular intervals`, win.get(ip).times[0]);
    }
  }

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

  /** Blocks `ip`; returns false when it is a limit-only host (the caller then answers 429 instead of 403). */
  function block(ip, rule, detail, firstSeen) {
    if (limitOnly(ip)) return false;
    const t = now();
    const w = win.get(ip);
    const old = strikes.get(ip);
    const n = (old && t - old.last < (cfg.strikeDecayMs) ? old.n : 0) + 1;
    strikes.set(ip, { n, last: t });
    const ttlMs = Math.min(cfg.blockTtlMs * 2 ** (n - 1), cfg.maxBlockTtlMs);
    const { lastInsertRowid } = qInsertBlock.run(ip, rule, detail, t, t + ttlMs, ttlMs, n);
    const vec = w && ml ? features(w.times, w.reqs, cfg) : null;
    blocks.set(ip, { id: Number(lastInsertRowid), ip, rule, detail, createdAt: t, expiresAt: t + ttlMs, ttlMs, strikes: n, vec });
    // rule verdicts are the training labels; skip ml's own blocks so the model cannot reinforce itself.
    // A mass block (botnet-wide rule) teaches at most learnBudget examples per tick: enough signal, bounded cost.
    if (vec && rule !== "ml_anomaly" && rule !== "subnet_rate" && learnBudget-- > 0) ml.learn(ip, vec, 1);
    openIncident(rule, firstSeen);
    state.incident.blockedIps.add(ip);
    metrics.emit({ kind: "block", ip, rule, detail, ttlMs, strikes: n, geo: locate(ip) });
    onBlock(ip, ttlMs);
    // several simultaneous offenders means a distributed attack: tighten limits for everyone
    recentBlocks.push(t);
    while (recentBlocks[0] < t - cfg.windowMs) recentBlocks.shift();
    if (recentBlocks.length >= 3) setMode("under_attack");
    return true;
  }

  function unblock(ip, reason = "expired") {
    const b = blocks.get(ip);
    if (!b) return false;
    blocks.delete(ip);
    if (reason === "manual") {
      released.set(ip, now());
      // an operator releasing a block is a correction: teach the model this pattern was legitimate and forgive past strikes
      if (ml && b.vec) ml.learn(ip, b.vec, 0, "feedback");
      strikes.delete(ip);
    }
    qReleaseBlock.run(now(), b.id);
    metrics.emit({ kind: "unblock", ip, reason });
    onUnblock(ip);
    return true;
  }

  // ---- operator controls: a manual block never opens an incident, trains the model or flips attack mode; manual blocks and trusted addresses survive a restart
  const qSaveTrusted = db.query("INSERT INTO settings (key, value, updated_at) VALUES ('trusted', ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at");
  function setTrusted(list) { trustedList = list; trustedMatch = compileAllowlist(list); qSaveTrusted.run(JSON.stringify(list), now()); }
  try { const r = db.query("SELECT value FROM settings WHERE key = 'trusted'").get(); if (r) { trustedList = JSON.parse(r.value); trustedMatch = compileAllowlist(trustedList); } } catch {}
  for (const r of db.query("SELECT id, ip, detail, created_at, expires_at, ttl_ms FROM blocks WHERE rule = 'manual' AND released_at IS NULL AND expires_at > ?").all(now())) {
    blocks.set(r.ip, { id: r.id, ip: r.ip, rule: "manual", detail: r.detail, createdAt: r.created_at, expiresAt: r.expires_at, ttlMs: r.ttl_ms, strikes: 1, vec: null });
    onBlock(r.ip, r.expires_at - now());
  }

  /** Operator block of one address for `minutes` (1 minute to 7 days). Throws a readable message for anything that should not be blocked. */
  function manualBlock(raw, minutes = 60, note = "") {
    const ip = normalizeIp(String(raw ?? "").trim());
    if (!isIP(ip)) throw new Error("not an IP address");
    if (allow.has(ip)) throw new Error("this address is trusted or on the allowlist: remove it from there first");
    const ttlMs = Math.min(Math.max(Math.trunc(Number(minutes)) || 60, 1), 10080) * 60000;
    const t = now(), detail = String(note ?? "").replace(/[\r\n]/g, " ").slice(0, 120) || "blocked by operator";
    unblock(ip, "replaced");
    const { lastInsertRowid } = qInsertBlock.run(ip, "manual", detail, t, t + ttlMs, ttlMs, 1);
    blocks.set(ip, { id: Number(lastInsertRowid), ip, rule: "manual", detail, createdAt: t, expiresAt: t + ttlMs, ttlMs, strikes: 1, vec: null });
    released.delete(ip);
    metrics.emit({ kind: "block", ip, rule: "manual", detail, ttlMs, strikes: 1, geo: locate(ip) });
    onBlock(ip, ttlMs);
    return { ip, expiresAt: t + ttlMs };
  }

  /** Never judge or block this address (or IPv4 range of at least 65,536 addresses). Unblocks it if it is blocked now. */
  function trust(raw) {
    const e = normalizeIp(String(raw ?? "").trim());
    const cidr = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(e);
    if (!(isIP(e) || (cidr && isIP(cidr[1]) && Number(cidr[2]) >= 16 && Number(cidr[2]) <= 32))) throw new Error("expected an IP address or an IPv4 range like 203.0.113.0/24 (at least /16)");
    if (trustedList.length >= 200) throw new Error("too many trusted entries (200)");
    if (!trustedList.includes(e)) setTrusted([...trustedList, e]);
    for (const ip of [...blocks.keys()]) if (allow.has(ip)) unblock(ip, "manual");
    return trustedList;
  }
  function untrust(raw) {
    const e = normalizeIp(String(raw ?? "").trim());
    if (!trustedList.includes(e)) return false;
    setTrusted(trustedList.filter((x) => x !== e));
    return true;
  }

  return {
    state,
    manualBlock, trust, untrust, trusted: () => [...trustedList],
    baselineSize: () => baseline.size,
    trackedIps: () => win.size,
    blocks: () => [...blocks.values()],
    /** Active blocks and recent operator releases, for peer nodes. */
    exportState: () => ({
      blocks: [...blocks.values()].map(({ ip, rule, detail, createdAt, expiresAt, ttlMs, strikes }) => ({ ip, rule, detail, createdAt, expiresAt, ttlMs, strikes })),
      released: Object.fromEntries([...released].filter(([, t]) => now() - t < 600000)),
    }),
    /** Adopts a peer's blocks and releases. Returns how many changed. Peer data never opens incidents or trains the model. */
    importState({ blocks: remote = [], released: rel = {} }) {
      let changed = 0;
      for (const [ip, at] of Object.entries(rel)) {
        if (at > (released.get(ip) ?? 0)) { released.set(ip, at); if (blocks.get(ip)?.createdAt <= at && unblock(ip, "synced")) changed++; /* <=: a block and its release can share a millisecond */ }
      }
      for (const b of remote) {
        const t = now();
        if (blocks.has(b.ip) || b.expiresAt <= t || allow.has(b.ip) || limitOnly(b.ip) || (released.get(b.ip) ?? 0) >= b.createdAt) continue;
        const { lastInsertRowid } = qInsertBlock.run(b.ip, b.rule, b.detail, b.createdAt, b.expiresAt, b.ttlMs, b.strikes);
        blocks.set(b.ip, { ...b, id: Number(lastInsertRowid), vec: null });
        strikes.set(b.ip, { n: b.strikes, last: b.createdAt });
        metrics.emit({ kind: "block", ip: b.ip, rule: b.rule, detail: `${b.detail} (from peer)`, ttlMs: b.ttlMs, strikes: b.strikes, geo: locate(b.ip) });
        onBlock(b.ip, b.expiresAt - t);
        changed++;
      }
      return changed;
    },
    isBlocked: (ip) => blocks.has(ip),
    unblock,
    allowed: (ip) => allow.has(ip),

    /** Demo helper: release every block, forget windows and leave attack mode. */
    reset() {
      for (const ip of [...blocks.keys()]) unblock(ip, "reset");
      win.clear();
      strikes.clear();
      slowHits.clear();
      baseline.clear();
      if (state.incident) {
        saveIncident(now()); // must run before lastTrigger is cleared, or recovery_ms becomes a huge epoch value
        state.incident = null;
      }
      state.lastTrigger = 0;
      setMode("normal");
    },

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
    check({ ip, path, ua, fp = ua }) {
      if (allow.has(ip)) return { action: "allow" };
      if (blocks.has(ip)) return { action: "block", rule: blocks.get(ip).rule };
      const t = now();
      let w = win.get(ip);
      if (!w) {
        if (win.size >= cfg.maxTrackedIps) win.delete(win.keys().next().value); // oldest-tracked goes first: memory stays bounded under a spoofed-source spray
        win.set(ip, (w = { times: [], reqs: [], ua, fp }));
      }
      w.times.push(t);
      w.reqs.push(path);
      w.ua = ua;
      w.fp = fp;
      trim(w, t);

      if (w.times.length > cfg.ipLimit) {
        return block(ip, "ip_rate", `${w.times.length} requests in ${cfg.windowMs / 1000}s (limit ${cfg.ipLimit})`, w.times[0]) ? { action: "block", rule: "ip_rate" } : { action: "limit", rule: "ip_rate" };
      }
      let mlScore;
      if (ml && w.times.length >= (cfg.mlMinReqs)) {
        const v = features(w.times, w.reqs, cfg);
        mlScore = ml.score(v);
        if (mlScore > (cfg.mlThreshold)) {
          return block(ip, "ml_anomaly", `anomaly score ${mlScore.toFixed(2)} at ${w.times.length} requests/window`, w.times[0]) ? { action: "block", rule: "ml_anomaly", mlScore } : { action: "limit", rule: "ml_anomaly", mlScore };
        }
      }
      if (state.mode === "under_attack") {
        // while an attack is being throttled it is not over: every limited request restarts the calm timer
        if (w.times.length > cfg.softLimit) { state.lastTrigger = now(); return { action: "limit", rule: "soft_limit", mlScore }; }
        // a confirmed surge page is rationed per client much harder than the rest of the site (catches many hosts each sending a few requests)
        if (state.surgePaths.length && state.surgePaths.some((sp) => sp.path === path) && w.reqs.filter((x) => x === path).length > cfg.surgePathLimit) {
          state.lastTrigger = now();
          return { action: "limit", rule: "surge_limit", mlScore };
        }
      }
      return { action: "allow", mlScore };
    },

    tick() {
      const t = now();
      for (const [ip, b] of blocks) if (b.expiresAt <= t) unblock(ip);
      for (const [ip, w] of win) {
        trim(w, t);
        if (!w.times.length) win.delete(ip);
      }
      for (const [ip, hits] of slowHits) if (!hits.length || hits.at(-1) < t - 30000) slowHits.delete(ip);
      for (const [ip, at] of calmSeen) if (t - at > 120000) calmSeen.delete(ip);
      for (const [ip, st] of strikes) if (t - st.last > (cfg.strikeDecayMs) && !blocks.has(ip)) strikes.delete(ip);
      learnBudget = 200;
      db.transaction(() => crossClientRules(t))(); // one commit for a mass block instead of one fsync-ish write per host
      if (ml) {
        ml.reload();
        // sample calm, unblocked clients as the "normal" class so the model does not only see attackers
        if (state.mode === "normal" && tickN % 2 === 0) {
          let budget = 20; // per tick, and each IP at most once a minute, so one slow attacker cannot teach the model its pattern is normal
          for (const [ip, w] of win) {
            if (budget <= 0) break;
            if (w.times.length < 5 || blocks.has(ip) || t - (calmSeen.get(ip) ?? 0) < 60000) continue;
            const v = features(w.times, w.reqs, cfg);
            if (v[0] > 0.25 || ml.score(v) >= 0.3) continue; // only clearly low-rate clients are "normal" (a 50-request/5s sprayer scores low but is not calm); anything the model already finds suspicious is not either
            calmSeen.set(ip, t);
            budget--;
            ml.learn(ip, v, 0, "calm");
          }
        }
      }
      // odd-hour rule: traffic far above what this hour of the day normally sees
      const rpsNow = metrics.rps(3);
      const h = hourly[new Date(t).getHours()];
      const oddSpike = h.n >= cfg.oddHourWarmTicks && rpsNow > Math.max(cfg.oddHourMinRps, cfg.oddHourFactor * h.rps);
      if (oddSpike && t - lastOddAlert > 60000) {
        lastOddAlert = t;
        openIncident("odd_hour_spike");
        metrics.emit({ kind: "alert", rule: "odd_hour_spike", detail: `${rpsNow.toFixed(0)} req/s at ${new Date(t).getHours()}:00, usually ~${h.rps.toFixed(1)}` });
      } else if (!oddSpike && state.mode === "normal" && !state.incident) {
        // slow learning, bounded growth: a ramp cannot teach the baseline a flood
        h.rps = h.n ? ewma(h.rps, Math.min(rpsNow, h.rps * 1.5 + 2), 0.002) : rpsNow;
        h.n++;
      }
      if (tickN % 600 === 0) qSaveHourly.run(JSON.stringify(hourly), t);
      // long-period bursts: coarse 10 s series over the last hour, checked once a minute
      if (tickN % 10 === 0) {
        coarse.push(metrics.counters.requests - lastCount);
        lastCount = metrics.counters.requests;
        if (coarse.length > 360) coarse.shift();
        if (tickN % 60 === 0 && coarse.length >= 120 && t - lastLongAlert > 300000) {
          const hit = periodicSpike(coarse, { minLag: 3, maxLag: 120 });
          if (hit) {
            lastLongAlert = t;
            state.periodic = { ...hit, lag: hit.lag * 10, at: t };
            openIncident("periodic_spike");
            metrics.emit({ kind: "alert", rule: "periodic_spike", detail: `bursts repeat every ~${hit.lag * 10}s (long window, autocorrelation ${hit.corr.toFixed(2)})` });
          }
        }
      }
      // periodic bursts (e.g. a spike every N seconds) look unnatural: check the last 2 minutes every 5 s
      if (++tickN % 5 === 0 && t - lastPeriodicAlert > 60000) {
        const hit = periodicSpike(metrics.seriesLast(120).map((b) => b.total));
        if (hit) {
          lastPeriodicAlert = t;
          state.periodic = { ...hit, at: t };
          openIncident("periodic_spike");
          metrics.emit({ kind: "alert", rule: "periodic_spike", detail: `bursts repeat every ~${hit.lag}s (autocorrelation ${hit.corr.toFixed(2)})` });
        }
      }
      const rps = metrics.rps(3);
      if (state.incident) state.incident.peakRps = Math.max(state.incident.peakRps, rps);
      if (rps > cfg.globalRps) openIncident("global_surge");
      if (rps > cfg.globalRps) setMode("under_attack");
      // recovery: nothing triggered for calmMs and no active blocks -> leave attack mode, close incident
      if (state.incident && t - state.lastTrigger > cfg.calmMs) { // lastTrigger moves on every new block, so a lingering long block cannot pin attack mode
        setMode("normal");
        saveIncident(t);
        metrics.emit({ kind: "incident_close", recoveryMs: t - state.lastTrigger, ttdMs: state.incident.detectedAt - state.incident.startedAt });
        state.incident = null;
      }
    },
  };
}
