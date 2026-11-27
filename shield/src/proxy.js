import { config } from "./config.js";

const REASONS = { 200: "OK", 400: "Bad Request", 403: "Forbidden", 413: "Payload Too Large", 404: "Not Found", 429: "Too Many Requests", 431: "Request Header Fields Too Large", 502: "Bad Gateway", 503: "Service Unavailable" };
const enc = new TextEncoder();
const dec = new TextDecoder("latin1");
const MAX_HEAD = 16 * 1024;
const MAX_BODY = 64 * 1024;
const CACHE_TTL_MS = 5000;
const STALE_MS = 60000;

/** Raw-TCP HTTP reverse proxy: parse -> detector verdict -> load-balanced upstream (or cache) -> respond. */
export function startProxy({ cfg = config, detector, metrics, writer, log }) {
  const upstreams = cfg.upstreams.map((addr) => ({ addr, healthy: true }));
  const cache = new Map();
  const conns = new Map(); // peer ip -> open connection count
  let rr = 0;

  async function pollHealth() {
    for (const u of upstreams) {
      try {
        const r = await fetch(`http://${u.addr}/healthz`, { signal: AbortSignal.timeout(1000) });
        u.healthy = r.ok;
      } catch {
        u.healthy = false;
      }
    }
  }
  pollHealth();
  const healthTimer = setInterval(pollHealth, 2000);

  function pickUpstream(skip) {
    for (let i = 0; i < upstreams.length; i++) {
      const u = upstreams[rr++ % upstreams.length];
      if (u.healthy && u !== skip) return u;
    }
    return null;
  }

  /** Forwards to a healthy upstream, failing over once. Only network errors demote an upstream. */
  async function forward(method, target, headers, body) {
    let tried = null;
    for (let attempt = 0; attempt < 2; attempt++) {
      const u = pickUpstream(tried);
      if (!u) break;
      try {
        const res = await fetch(`http://${u.addr}${target}`, {
          method, headers, body: body?.length ? body : undefined, redirect: "manual", signal: AbortSignal.timeout(5000),
        });
        return { status: res.status, headers: res.headers, body: new Uint8Array(await res.arrayBuffer()) };
      } catch {
        u.healthy = false;
        tried = u;
        log("warn", "upstream failed, failing over", { upstream: u.addr });
      }
    }
    return null;
  }

  function send(socket, status, headers, body) {
    const h = { ...headers, "content-length": headers["content-length"] ?? String(body.length), connection: "close", "x-shield": "1" };
    let head = `HTTP/1.1 ${status} ${REASONS[status] ?? "OK"}\r\n`;
    for (const [k, v] of Object.entries(h)) for (const x of [v].flat()) head += `${k}: ${String(x).replace(/[\r\n]/g, " ")}\r\n`;
    socket.write(enc.encode(head + "\r\n"));
    if (body.length) socket.write(body);
    socket.end();
  }
  const sendText = (socket, status, text, extra = {}) => send(socket, status, { "content-type": "text/plain; charset=utf-8", ...extra }, enc.encode(text));

  function parseHead(text) {
    const [line, ...rest] = text.split("\r\n");
    const [method, target] = line.split(" ");
    if (!method || !target) return null;
    const headers = {};
    for (const l of rest) {
      const i = l.indexOf(":");
      if (i > 0) headers[l.slice(0, i).trim().toLowerCase()] = l.slice(i + 1).trim();
    }
    return { method, target, headers };
  }

  async function handle(socket, peerIp, req, body) {
    const t0 = performance.now();
    const { method, target, headers } = req;
    const ip = cfg.trustXff && headers["x-forwarded-for"] ? headers["x-forwarded-for"].split(",")[0].trim() : peerIp;
    const path = target.split("?")[0];
    const ua = headers["user-agent"] ?? "";
    const verdict = detector.check({ ip, path, ua, method, headers });
    const done = (status, extra = {}) => {
      const latency = performance.now() - t0;
      const blocked = verdict.action === "block" || verdict.action === "limit";
      metrics.recordRequest({ served: status < 500 && !blocked, blocked, latencyMs: latency, cached: extra.cached });
      const row = { ts: Date.now(), ip, method, path, ua, status, latency, verdict: verdict.action, rule: verdict.rule, mlScore: verdict.mlScore };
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
    // requests carrying credentials are per-user: never answer them from, or store them in, the shared cache
    const personal = !!(headers.cookie || headers.authorization);
    const key = target;
    const hit = method === "GET" && !personal ? cache.get(key) : null;
    const fresh = hit && Date.now() - hit.at < (detector.state.mode === "under_attack" ? STALE_MS : CACHE_TTL_MS);
    if (fresh) {
      send(socket, hit.status, { ...hit.headers, "x-cache": "HIT" }, hit.body);
      return done(hit.status, { cached: true });
    }

    const fwdHeaders = { ...headers, "x-forwarded-for": ip };
    delete fwdHeaders.host;
    delete fwdHeaders.connection;
    delete fwdHeaders["content-length"];
    const res = await forward(method, target, fwdHeaders, body);
    if (!res) {
      if (hit) {
        send(socket, hit.status, { ...hit.headers, "x-cache": "STALE" }, hit.body); // serve stale when every backend is down
        return done(hit.status, { cached: true });
      }
      sendText(socket, 502, "All backends unavailable\n");
      return done(502);
    }
    const outHeaders = {};
    for (const k of ["content-type", "x-served-by", "location", "cache-control"]) if (res.headers.get(k)) outHeaders[k] = res.headers.get(k);
    if (method === "HEAD" && res.headers.get("content-length")) outHeaders["content-length"] = res.headers.get("content-length");
    const cookies = res.headers.getSetCookie();
    if (cookies.length) outHeaders["set-cookie"] = cookies;
    const shareable = !cookies.length && !/private|no-store/i.test(outHeaders["cache-control"] ?? "") && !personal;
    if (method === "GET" && res.status === 200 && shareable && res.body.length < 256 * 1024) {
      cache.set(key, { at: Date.now(), status: res.status, headers: outHeaders, body: res.body });
      if (cache.size > 500) cache.delete(cache.keys().next().value);
    }
    send(socket, res.status, outHeaders, res.body);
    done(res.status);
  }

  function stall(socket, st, kind) {
    if (st.handled && kind === "slowloris") return;
    metrics.recordSlow();
    detector.slow(st.ip, kind);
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
        // blocked peers are dropped before any bytes are read (cheapest possible rejection)
        if (detector.isBlocked(ip)) {
          metrics.recordBlockedConn();
          return socket.terminate();
        }
        const n = (conns.get(ip) ?? 0) + 1;
        conns.set(ip, n);
        socket.data = { ip, counted: true, handled: true, timer: null }; // so close() always releases this slot
        if (n > cfg.detector.maxConnsPerIp && !detector.allowed(ip)) {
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
        const headEnd = dec.decode(st.buf).indexOf("\r\n\r\n");
        if (headEnd < 0) {
          if (st.buf.length > MAX_HEAD) {
            st.handled = true;
            sendText(socket, 431, "headers too large\n");
          }
          return;
        }
        const req = parseHead(dec.decode(st.buf.subarray(0, headEnd)));
        if (!req) {
          st.handled = true;
          return socket.end();
        }
        const declared = Number(req.headers["content-length"] ?? 0) || 0;
        if (declared > MAX_BODY || declared < 0) { // never forward a truncated body: reject it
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
        clearTimeout(st.timer);
        const n = (conns.get(st.ip) ?? 1) - 1;
        if (n <= 0) conns.delete(st.ip);
        else conns.set(st.ip, n);
      },
      error(_s, e) { log("debug", "socket error", { err: String(e) }); },
    },
  });
  log("info", "shield proxy listening", { port: cfg.proxyPort, upstreams: cfg.upstreams });
  return { upstreams, cache, stop() { clearInterval(healthTimer); server.stop(true); } };
}
