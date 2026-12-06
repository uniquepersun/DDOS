import { isIP } from "node:net";
import { config } from "./config.js";
import { createSites } from "./sites.js";
import { compileAllowlist, isPrivateIp, isLoopback, normalizeIp } from "./rules.js";

const REASONS = { 200: "OK", 400: "Bad Request", 403: "Forbidden", 405: "Method Not Allowed", 501: "Not Implemented", 413: "Payload Too Large", 404: "Not Found", 429: "Too Many Requests", 431: "Request Header Fields Too Large", 502: "Bad Gateway", 503: "Service Unavailable" };
const enc = new TextEncoder();
/** Index of the first CRLFCRLF at or after `from`, or -1. Byte search: no decoding of the whole buffer per chunk. */
function findHeadEnd(buf, from) {
  for (let i = from; i + 3 < buf.length; i++) if (buf[i] === 13 && buf[i + 1] === 10 && buf[i + 2] === 13 && buf[i + 3] === 10) return i;
  return -1;
}
const dec = new TextDecoder("latin1");
const MAX_HEAD = 16 * 1024;
const METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
const HOP_BY_HOP = ["host", "connection", "content-length", "transfer-encoding", "te", "upgrade", "keep-alive", "proxy-connection", "trailer"];
// response headers the shield must not copy: hop-by-hop ones, and framing it recomputes itself (fetch already decompressed the body)
const DROP_RESPONSE = new Set(["connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "proxy-authenticate", "content-encoding", "content-length", "alt-svc", "set-cookie", "x-shield"]);
// client-supplied identity headers an origin might trust: the shield states the client address itself
const DROP_REQUEST = ["forwarded","true-client-ip", "cf-connecting-ip", "x-client-ip", "x-shield-secret"];
const CORE_HEADERS = ["accept", "accept-language", "accept-encoding", "connection", "cache-control", "upgrade-insecure-requests", "sec-fetch-mode", "referer", "cookie", "dnt"];
const MAX_FIELD = 256; // path / user-agent kept in state and logs
const CACHE_TTL_MS = 5000;
const STALE_MS = 60000;

/** Raw-TCP HTTP reverse proxy: parse -> detector verdict -> load-balanced upstream (or cache) -> respond. */
export function startProxy({ cfg = config, detector, metrics, writer, log, sites: sharedSites, budget = null, policy = null }) {
  const sites = sharedSites ?? createSites({ cfg, log }); // multi-site registry; without one, only the default UPSTREAMS exist
  const cache = new Map(); // "host + target" -> response (a cache entry is never shared across sites)
  const inflight = new Map(); // cache key -> pending upstream promise
  let active = 0; // upstream calls in flight
  const conns = new Map(); // peer ip -> open connection count
  let openTotal = 0; // all open connections
  const trustedList = compileAllowlist(cfg.trustedProxies);
  /** Peers that are our own platform proxy (Fly, Caddy, a load balancer): never judged as clients, and allowed to name the real client. */
  const isTrusted = (peer) => trustedList(peer) || (cfg.trustPrivatePeers && isPrivateIp(peer));

  function pickUpstream(site, skip) {
    for (let i = 0; i < site.origins.length; i++) {
      const u = site.origins[site.rr++ % site.origins.length];
      if (u.healthy && u !== skip) return u;
    }
    return null;
  }

  /** Reads a response body but gives up beyond maxResponseBytes: the proxy buffers whole responses, so one huge download must not exhaust memory. */
  async function readCapped(res) {
    const chunks = [];
    let n = 0;
    for await (const c of res.body ?? []) {
      n += c.length;
      if (n > cfg.maxResponseBytes) return null;
      chunks.push(c);
    }
    const out = new Uint8Array(n);
    let at = 0;
    for (const c of chunks) { out.set(c, at); at += c.length; }
    return out;
  }

  /** Forwards to a healthy origin of the site, failing over once. Only network errors demote an origin. */
  async function forward(site, method, target, headers, body) {
    let tried = null;
    for (let attempt = 0; attempt < 2; attempt++) {
      const u = pickUpstream(site, tried);
      if (!u) break;
      try {
        const res = await fetch(`${u.base}${target}`, {
          method, headers, body: body?.length ? body : undefined, redirect: "manual", signal: AbortSignal.timeout(cfg.originTimeoutMs),
        });
        const data = await readCapped(res);
        if (!data) return { tooBig: true };
        return { status: res.status, headers: res.headers, body: data, origin: u.base };
      } catch (err) {
        // only a refused/reset connection says the backend is down; a slow answer or a bad request must not take it out of rotation
        if (/refused|reset|closed|unreachable|ECONN|EHOST/i.test(`${err?.code} ${err?.message}`) && err?.name !== "TimeoutError") u.healthy = false;
        tried = u;
        log("warn", "origin failed, failing over", { origin: u.addr, err: String(err?.code ?? err?.name) });
      }
    }
    return null;
  }

  function send(socket, status, headers, body) {
    const h = { ...headers, "content-length": headers["content-length"] ?? String(body.length), connection: "close", "x-shield": "1" };
    let head = `HTTP/1.1 ${status} ${REASONS[status] ?? "OK"}\r\n`;
    for (const [k, v] of Object.entries(h)) for (const x of [v].flat()) head += `${k}: ${String(x).replace(/[\r\n]/g, " ")}\r\n`;
    budget?.add(head.length + 2 + body.length);
    socket.write(enc.encode(head + "\r\n"));
    if (body.length) socket.write(body);
    socket.end();
  }
  const sendText = (socket, status, text, extra = {}) => send(socket, status, { "content-type": "text/plain; charset=utf-8", ...extra }, enc.encode(text));

  function parseHead(text) {
    if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\n(?!$)/.test(text.replace(/\r\n/g, ""))) return { bad: "control characters in request head" };
    const [line, ...rest] = text.split("\r\n");
    const [method, target] = line.split(" ");
    if (!method || !target) return null;
    const headers = {};
    for (const l of rest) {
      const i = l.indexOf(":");
      if (i <= 0) continue;
      const k = l.slice(0, i).trim().toLowerCase();
      if (k === "content-length" && k in headers) return { bad: "duplicate content-length" };
      headers[k] = l.slice(i + 1).trim();
    }
    return { method, target, headers };
  }

  /** Source address to judge: a platform header (e.g. Fly-Client-IP) from a trusted peer, else X-Forwarded-For when enabled,
   *  else the TCP peer. When TRUSTED_PROXIES is set only those peers may name a client at all; the hop chosen is the right-most one
   *  not added by our own proxies (CIDRs allowed); a loopback or invalid value is never accepted from a header. */
  function clientIp(peerIp, headers) {
    const peer = normalizeIp(peerIp);
    const named = cfg.clientIpHeader && isTrusted(peer) ? normalizeIp((headers[cfg.clientIpHeader.toLowerCase()] ?? "").trim()) : "";
    if (named && isIP(named) && !isLoopback(named)) return named;
    const xff = headers["x-forwarded-for"];
    if (!cfg.trustXff || !xff) return peer;
    if (cfg.trustedProxies.length && !isTrusted(peer)) return peer; // a direct caller cannot claim to be someone else when we know who our proxies are
    const hops = xff.split(",").map((x) => normalizeIp(x.trim()));
    for (let i = hops.length - 1; i >= 0; i--) {
      if (trustedList(hops[i])) continue; // that hop is one of ours: keep looking leftwards
      return isIP(hops[i]) && !isLoopback(hops[i]) ? hops[i] : peer;
    }
    return peer;
  }

  async function handle(socket, peerIp, req, body) {
    const t0 = performance.now();
    const { method, target, headers } = req;
    if (target === "/__shield/healthz") { // for an LB / keepalived: 200 while at least one backend is healthy
      const all = sites.origins();
      const up = all.filter((u) => u.healthy).length;
      const ok = up > 0 || all.length === 0; // a fresh multi-site shield with no sites yet is healthy; one site's origin being down is not the shield's failure
      return send(socket, ok ? 200 : 503, { "content-type": "application/json" }, enc.encode(JSON.stringify({ status: ok ? "ok" : "no healthy backend", mode: detector.state.mode, backendsUp: up })));
    }
    if (budget?.paused) return sendText(socket, 503, "Paused: the monthly traffic budget is used up\n", { "retry-after": "3600" }); // before any detection work: as cheap as possible
    const ip = clientIp(peerIp, headers);
    const host = sites.normalizeHost(headers.host);
    const path = target.split("?")[0].slice(0, MAX_FIELD);
    const ua = (headers["user-agent"] ?? "").slice(0, MAX_FIELD);
    // browser fingerprint: real browsers of one version send the same UA, language, accept and header-name set; a script rarely copies all four
    const core = CORE_HEADERS.map((h) => (headers[h] === undefined ? "0" : "1")).join(""); // which common browser headers are present; an extra junk header cannot split a botnet into new profiles
    const fp = `${ua}|${(headers["accept-language"] ?? "").slice(0, 32)}|${(headers.accept ?? "").slice(0, 64)}|${core}`;
    let verdict = detector.check({ ip, path: `${sites.resolve(host) ? host : "(unknown)"}${path}`, ua, fp, method, headers }); // path is per site: two sites' "/" must not share a baseline
    // operator rules apply to everyone who is not trusted; they run after detection so a scanner hammering a blocked path is still rate-limited
    if (policy && verdict.action === "allow" && !detector.allowed(ip)) {
      const byPath = policy.matchPath(path);
      const byCountry = byPath ? null : policy.matchCountry(ip);
      if (byPath || byCountry) verdict = { action: "block", rule: byPath ? "path_rule" : "country_rule" };
    }
    const done = (status, extra = {}) => {
      const latency = performance.now() - t0;
      const blocked = verdict.action === "block" || verdict.action === "limit";
      metrics.recordRequest({ served: status < 500 && !blocked, blocked, latencyMs: latency, cached: extra.cached, site: sites.has(host) ? host : undefined });
      const row = { ts: Date.now(), ip, method, path, ua, status, latency, verdict: verdict.action, rule: verdict.rule, mlScore: verdict.mlScore, host };
      writer.write(row);
      metrics.emit({ kind: "req", ip, method, path, status, ms: Math.round(latency * 10) / 10, verdict: verdict.action, rule: verdict.rule, cached: !!extra.cached });
    };

    if (verdict.action === "block") {
      sendText(socket, 403, `Blocked by DDoS shield: ${verdict.rule}\n`);
      return done(403);
    }
    if (verdict.action === "limit") {
      sendText(socket, 429, "Too many requests while under attack\n", { "retry-after": "5" });
      return done(429);
    }

    if (!target.startsWith("/")) { // "GET foo" / absolute-form: never build an upstream URL from it
      sendText(socket, 400, "bad request target\n");
      return done(400);
    }
    if (!METHODS.has(method)) {
      sendText(socket, 405, "method not allowed\n", { allow: [...METHODS].join(", ") });
      return done(405);
    }
    if (headers["transfer-encoding"]) { // chunked bodies are not supported; refusing beats mis-framing the request
      sendText(socket, 501, "transfer-encoding not supported\n");
      return done(501);
    }
    const site = sites.resolve(host);
    if (!site) { // not a registered site: nothing to forward to
      sendText(socket, 404, "no protected site is configured for this host\n");
      return done(404);
    }
    // requests carrying credentials are per-user: never answer them from, or store them in, the shared cache
    const personal = !!(headers.cookie || headers.authorization);
    const key = `${host}${target}`;
    const cacheable = method === "GET" && !personal && !target.includes("?"); // unique query strings would bypass and then evict the cache
    const hit = cacheable ? cache.get(key) : null;
    const fresh = hit && Date.now() - hit.at < (detector.state.mode === "under_attack" ? STALE_MS : CACHE_TTL_MS);
    if (fresh) {
      send(socket, hit.status, { ...hit.headers, "x-cache": "HIT" }, hit.body);
      return done(hit.status, { cached: true });
    }

    const fwdHeaders = { ...headers, "x-forwarded-for": ip, "x-real-ip": ip, "x-forwarded-host": host };
    for (const h of HOP_BY_HOP) delete fwdHeaders[h];
    for (const h of DROP_REQUEST) delete fwdHeaders[h]; // a client must not forge its identity or our origin credential
    if (cfg.originSecret) fwdHeaders["x-shield-secret"] = cfg.originSecret; // the origin rejects requests without it: traffic that bypasses the shield is refused
    // identical cacheable GETs in flight share one upstream call; total in-flight upstream calls are capped so a flood of cache misses cannot pile onto the backend
    const call = () => forward(site, method, target, fwdHeaders, body);
    let res;
    if (cacheable && inflight.has(key)) res = await inflight.get(key);
    else if (active >= cfg.maxUpstreamInflight) {
      sendText(socket, 503, "backend busy\n", { "retry-after": "2" });
      return done(503);
    } else {
      active++;
      const p = call().finally(() => { active--; inflight.delete(key); });
      if (cacheable) inflight.set(key, p);
      res = await p;
    }
    if (res?.tooBig) {
      sendText(socket, 502, "origin response too large for the shield to buffer\n");
      return done(502);
    }
    if (!res) {
      if (hit) {
        send(socket, hit.status, { ...hit.headers, "x-cache": "STALE" }, hit.body); // serve stale when every backend is down
        return done(hit.status, { cached: true });
      }
      sendText(socket, 502, "All backends unavailable\n");
      return done(502);
    }
    // everything the origin sent (CSP, HSTS, CORS, ETag, Content-Disposition ...) reaches the visitor: dropping them would break and weaken the protected site
    const outHeaders = {};
    for (const [k, v] of res.headers) if (!DROP_RESPONSE.has(k)) outHeaders[k] = v;
    if (method === "HEAD" && res.headers.get("content-length")) outHeaders["content-length"] = res.headers.get("content-length");
    // a redirect to the origin's own address would send the visitor around the shield: point it at the public name (scheme-relative keeps http/https as the visitor used it)
    const loc = outHeaders.location;
    if (loc && sites.has(host) && res.origin && (loc === res.origin || loc.startsWith(res.origin + "/") || loc.startsWith(res.origin + "?"))) outHeaders.location = `//${host}${loc.slice(res.origin.length)}`;
    const cookies = res.headers.getSetCookie();
    if (cookies.length) outHeaders["set-cookie"] = cookies;
    const vary = (res.headers.get("vary") ?? "").trim().toLowerCase();
    const shareable = !cookies.length && !/private|no-store/i.test(outHeaders["cache-control"] ?? "") && !personal && (!vary || vary === "accept-encoding"); // a response that varies by another header (language, device) must not be shared
    if (cacheable && res.status === 200 && shareable && res.body.length < 256 * 1024) {
      cache.set(key, { at: Date.now(), status: res.status, headers: outHeaders, body: res.body });
      if (cache.size > 500) cache.delete(cache.keys().next().value);
    }
    send(socket, res.status, outHeaders, res.body);
    done(res.status);
  }

  function stall(socket, st, kind) {
    if (st.handled && kind === "slowloris") return;
    if (kind === "slowloris" && !st.buf.length) { // idle pre-connected browser socket: close quietly, not an attack signal
      st.handled = true;
      return socket.terminate();
    }
    metrics.recordSlow();
    if (!isTrusted(st.ip)) detector.slow(st.ip, kind); // a platform proxy stalling is not a client attack
    metrics.emit({ kind: "slow", ip: st.ip, rule: kind });
    st.handled = true;
    socket.terminate();
  }

  const server = Bun.listen({
    hostname: "0.0.0.0",
    port: cfg.proxyPort,
    socket: {
      open(socket) {
        const ip = socket.remoteAddress;
        if (openTotal >= cfg.maxOpenConns) { // out of room: refuse before allocating anything
          metrics.recordBlockedConn();
          return socket.terminate();
        }
        // blocked peers are dropped before any bytes are read (cheapest possible rejection)
        if (detector.isBlocked(ip)) {
          metrics.recordBlockedConn();
          return socket.terminate();
        }
        openTotal++; // counted only once close() will release it (data.counted below)
        const n = (conns.get(ip) ?? 0) + 1;
        conns.set(ip, n);
        socket.data = { ip, counted: true, handled: true, timer: null }; // so close() always releases this slot
        if (n > cfg.detector.maxConnsPerIp && !detector.allowed(ip) && !isTrusted(ip)) {
          detector.connFlood(ip, n);
          metrics.recordBlockedConn();
          return socket.terminate();
        }
        const st = { buf: new Uint8Array(0), handled: false, ip, counted: true, timer: null };
        // slowloris defence: headers must arrive within headerTimeoutMs
        st.timer = setTimeout(() => stall(socket, st, "slowloris"), cfg.headerTimeoutMs);
        socket.data = st;
      },
      data(socket, chunk) {
        const st = socket.data;
        if (!st || st.handled) return;
        const merged = new Uint8Array(st.buf.length + chunk.length);
        merged.set(st.buf);
        merged.set(chunk, st.buf.length);
        st.buf = merged;
        const headEnd = findHeadEnd(st.buf, Math.max(0, st.buf.length - chunk.length - 3)); // scan only the new bytes (+3 for a split delimiter)
        if (headEnd < 0) {
          if (st.buf.length > MAX_HEAD) {
            st.handled = true;
            sendText(socket, 431, "headers too large\n");
          }
          return;
        }
        if (headEnd > MAX_HEAD) {
          st.handled = true;
          return sendText(socket, 431, "headers too large\n");
        }
        const req = parseHead(dec.decode(st.buf.subarray(0, headEnd)));
        if (!req || req.bad || (req.headers["content-length"] !== undefined && !/^\d+$/.test(req.headers["content-length"]))) {
          st.handled = true;
          clearTimeout(st.timer);
          return req ? sendText(socket, 400, `bad request: ${req.bad ?? "invalid content-length"}\n`) : socket.end();
        }
        const declared = Number(req.headers["content-length"] ?? 0) || 0;
        if (declared > cfg.maxBodyBytes || declared < 0) { // never forward a truncated body: reject it
          st.handled = true;
          clearTimeout(st.timer);
          return sendText(socket, 413, "request body too large\n");
        }
        const len = declared;
        const bodyStart = headEnd + 4;
        clearTimeout(st.timer);
        if (st.buf.length - bodyStart < len) {
          // slow POST defence: the body must also arrive in time
          st.timer = setTimeout(() => stall(socket, st, "slow_post"), cfg.bodyTimeoutMs);
          return;
        }
        clearTimeout(st.timer);
        st.handled = true;
        handle(socket, st.ip, req, st.buf.subarray(bodyStart, bodyStart + len)).catch((e) => {
          log("error", "proxy handler failed", { err: String(e) });
          try { socket.end(); } catch {}
        });
      },
      close(socket) {
        const st = socket.data;
        if (!st?.counted) return;
        openTotal--;
        clearTimeout(st.timer);
        const n = (conns.get(st.ip) ?? 1) - 1;
        if (n <= 0) conns.delete(st.ip);
        else conns.set(st.ip, n);
      },
      error(_s, e) { log("debug", "socket error", { err: String(e) }); },
    },
  });
  log("info", "shield proxy listening", { port: cfg.proxyPort, upstreams: cfg.upstreams });
  return { get upstreams() { return sites.origins(); }, sites, cache, port: server.port, stop() { if (!sharedSites) sites.stop(); server.stop(true); } };
}
