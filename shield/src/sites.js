import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { isPrivateIp } from "./rules.js";

const HOSTNAME = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

/** "Shop.Example.com:8080" -> "shop.example.com". IPv6 literals and ports are stripped; anything odd stays odd and simply matches no site. */
export const normalizeHost = (h = "") => {
  const x = h.toLowerCase();
  const v6 = /^\[([^\]]+)\](:\d+)?$/.exec(x);
  return v6 ? v6[1] : x.replace(/:\d+$/, "").replace(/\.$/, "");
};

/**
 * Registry of protected sites: Host header -> origin servers. Persisted in SQLite (when a db is given), kept in memory for the hot path,
 * health-checked in the background. The operator-configured default backends (UPSTREAMS) answer for any host that is not registered.
 */
export function createSites({ db = null, cfg, log = () => {} }) {
  const sites = new Map(); // host -> { host, origins: [{ base, addr, healthy }], rr }
  const mkOrigin = (base, operator = false) => ({ base, addr: new URL(base).host, healthy: true, operator });
  const fallback = cfg.upstreams.length ? { host: "*", origins: cfg.upstreams.map((a) => mkOrigin(/^https?:\/\//.test(a) ? a : `http://${a}`, true)), rr: 0 } : null;

  const tomb = new Map(); // host -> time it was removed: lets a peer node learn about removals (last write wins)
  const qAll = db?.query("SELECT host, origins, updated_at, deleted FROM sites");
  const qPut = db?.query("INSERT INTO sites (host, origins, created_at, updated_at, deleted) VALUES (?,?,?,?,0) ON CONFLICT(host) DO UPDATE SET origins = excluded.origins, updated_at = excluded.updated_at, deleted = 0");
  const qDel = db?.query("UPDATE sites SET deleted = 1, updated_at = ? WHERE host = ?");
  for (const r of qAll?.all() ?? []) {
    if (r.deleted) tomb.set(r.host, r.updated_at);
    else sites.set(r.host, { host: r.host, origins: JSON.parse(r.origins).map(mkOrigin), rr: 0, updatedAt: r.updated_at });
  }

  /** An origin must be a public http(s) host: otherwise a registered "site" could aim the proxy at metadata services or the internal network. */
  async function checkOrigin(raw) {
    let u;
    try { u = new URL(raw); } catch { throw new Error(`invalid origin URL: ${String(raw).slice(0, 80)}`); }
    if (!/^https?:$/.test(u.protocol)) throw new Error("origin must be http or https");
    if (u.username || u.password) throw new Error("origin must not contain credentials");
    if (cfg.allowPrivateOrigins) return u.origin;
    const addrs = isIP(u.hostname.replace(/^\[|\]$/g, "")) ? [{ address: u.hostname.replace(/^\[|\]$/g, "") }] : await lookup(u.hostname, { all: true }).catch(() => { throw new Error(`origin host does not resolve: ${u.hostname}`); });
    if (addrs.some((a) => isPrivateIp(a.address))) throw new Error(`origin resolves to a private or internal address (${u.hostname}); set ALLOW_PRIVATE_ORIGINS=1 only for a trusted LAN`);
    return u.origin;
  }

  async function health(o) {
    let up = false;
    try {
      // operator defaults are our own backends and expose /healthz; a customer origin is trusted only after re-validation (its DNS may
      // have flipped to an internal address) and is probed with a cheap HEAD /, where anything below 500 means "up"
      if (o.operator) up = (await fetch(o.base + "/healthz", { signal: AbortSignal.timeout(1000) })).ok;
      else {
        await checkOrigin(o.base);
        up = (await fetch(o.base + "/", { method: "HEAD", redirect: "manual", signal: AbortSignal.timeout(2000) })).status < 500;
      }
    } catch { /* counts as a failed probe */ }
    // two failed probes in a row before demoting: one slow answer under load must not flap an origin (a refused connection on a real request still demotes at once)
    o.fails = up ? 0 : (o.fails ?? 0) + 1;
    if (up || o.fails >= 2) o.healthy = up;
  }
  const all = () => [...sites.values(), ...(fallback ? [fallback] : [])].flatMap((s) => s.origins);
  const poll = () => Promise.all(all().map(health));
  poll();
  const timer = setInterval(poll, 2000);

  return {
    normalizeHost,
    /** Site that answers for `host`, or the default backends, or null (unknown host). */
    resolve: (host) => sites.get(normalizeHost(host)) ?? fallback,
    has: (host) => sites.has(normalizeHost(host)),
    origins: all,
    async add(host, origins, updatedAt = Date.now()) {
      const h = normalizeHost(host);
      if (!HOSTNAME.test(h)) throw new Error("host must be a domain name like shop.example.com");
      if (!Array.isArray(origins) || !origins.length || origins.length > 8) throw new Error("origins must be 1 to 8 URLs");
      const clean = [...new Set(await Promise.all(origins.map(checkOrigin)))];
      sites.set(h, { host: h, origins: clean.map(mkOrigin), rr: 0, updatedAt });
      tomb.delete(h);
      qPut?.run(h, JSON.stringify(clean), updatedAt, updatedAt);
      poll();
      return { host: h, origins: clean };
    },
    remove(host, at = Date.now()) {
      const h = normalizeHost(host);
      const had = sites.delete(h);
      if (had) { tomb.set(h, at); qDel?.run(at, h); }
      return had;
    },
    /** Everything a peer needs to converge on this node's site list, removals included. */
    snapshot: () => [
      ...[...sites.values()].map((s) => ({ host: s.host, origins: s.origins.map((o) => o.base), updatedAt: s.updatedAt, deleted: false })),
      ...[...tomb].map(([host, updatedAt]) => ({ host, origins: [], updatedAt, deleted: true })),
    ],
    /** Last write wins per host. Origins go through the same validation as a local add, so a peer cannot smuggle in an internal target. */
    async merge(rows) {
      let changed = 0;
      for (const r of rows) {
        const have = sites.get(r.host)?.updatedAt ?? tomb.get(r.host) ?? 0;
        if (!(r.updatedAt > have)) continue;
        try {
          if (r.deleted) this.remove(r.host, r.updatedAt);
          else await this.add(r.host, r.origins, r.updatedAt);
          changed++;
        } catch (e) { log("warn", "peer site rejected", { host: r.host, err: String(e.message) }); }
      }
      return changed;
    },
    list: () => [...sites.values()].map((s) => ({ host: s.host, origins: s.origins.map((o) => ({ base: o.base, healthy: o.healthy })) })),
    stop: () => clearInterval(timer),
  };
}
