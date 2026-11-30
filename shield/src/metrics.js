/** Live counters, latency stats, per-second series and the event feed that the dashboard streams. */
export function createMetrics({ now = () => Date.now(), ringSize = 500 } = {}) {
  const c = { requests: 0, served: 0, blocked: 0, blockedConns: 0, slow: 0, cacheHits: 0, errors: 0 };
  const lat = [];
  const perSite = new Map(); // site -> { total, blocked }; keyed by registered site only, so a spoofed Host header cannot grow it
  const series = new Map(); // second -> {total, served, blocked}
  const ring = [];
  const subs = new Set();

  const bucket = () => {
    const s = Math.floor(now() / 1000);
    let b = series.get(s);
    if (!b) {
      b = { t: s, total: 0, served: 0, blocked: 0 };
      series.set(s, b);
      for (const k of series.keys()) if (k < s - 180) series.delete(k);
    }
    return b;
  };

  return {
    counters: c,
    siteStats: () => Object.fromEntries(perSite),
    recordRequest({ served, blocked, latencyMs, cached, site }) {
      if (site) {
        const t = perSite.get(site) ?? { total: 0, blocked: 0 };
        t.total++;
        if (blocked) t.blocked++;
        perSite.set(site, t);
      }
      c.requests++;
      const b = bucket();
      b.total++;
      if (blocked) {
        c.blocked++;
        b.blocked++;
      } else if (served) {
        c.served++;
        b.served++;
        if (cached) c.cacheHits++;
      } else c.errors++;
      if (latencyMs !== undefined && served) {
        lat.push(latencyMs);
        if (lat.length > 500) lat.shift();
      }
    },
    recordBlockedConn() {
      c.blockedConns++;
      bucket().blocked++;
      bucket().total++;
    },
    recordSlow() {
      c.slow++;
    },
    /** Requests per second over the last `n` seconds (excluding the in-progress second). */
    rps(n = 5) {
      const s = Math.floor(now() / 1000);
      let sum = 0;
      for (let i = 1; i <= n; i++) sum += series.get(s - i)?.total ?? 0;
      return sum / n;
    },
    latencyStats() {
      if (!lat.length) return { avg: 0, p95: 0 };
      const sorted = [...lat].sort((a, b) => a - b);
      return { avg: lat.reduce((a, b) => a + b, 0) / lat.length, p95: sorted[Math.floor(sorted.length * 0.95)] };
    },
    seriesLast(n = 120) {
      const s = Math.floor(now() / 1000);
      return Array.from({ length: n }, (_, i) => {
        const t = s - n + 1 + i;
        const b = series.get(t);
        return { t, total: b?.total ?? 0, served: b?.served ?? 0, blocked: b?.blocked ?? 0 };
      });
    },
    emit(event) {
      const e = { ts: now(), ...event };
      ring.push(e);
      if (ring.length > ringSize) ring.shift();
      for (const fn of subs) fn(e);
    },
    recent: (n = 100) => ring.slice(-n),
    subscribe(fn) {
      subs.add(fn);
      return () => subs.delete(fn);
    },
  };
}
