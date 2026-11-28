// Pure helpers used by the detector. No state, easy to unit test.

/** "203.0.113.7" -> "203.0.113.0/24". IPv6 / unknown shapes map to themselves. */
export function subnetOf(ip) {
  const m = /^(\d+\.\d+\.\d+)\.\d+$/.exec(ip);
  return m ? `${m[1]}.0/24` : ip;
}

/** Share of requests that hit the single most popular path (1 = everything hits one URL). */
export function topShare(counts) {
  let total = 0;
  let top = 0;
  for (const n of counts.values()) {
    total += n;
    if (n > top) top = n;
  }
  return total ? top / total : 0;
}

/** Shannon entropy (bits) of a path-count map. Low entropy = repetitive, bot-like behaviour. */
export function entropy(counts) {
  let total = 0;
  for (const n of counts.values()) total += n;
  if (!total) return 0;
  let h = 0;
  for (const n of counts.values()) {
    const p = n / total;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Exponentially weighted moving average update. */
export const ewma = (prev, x, alpha = 0.1) => (prev === undefined ? x : prev * (1 - alpha) + x * alpha);

/**
 * Detects periodic bursts (e.g. a spike every 10 s) in a per-second request series using
 * autocorrelation. Returns { lag, corr } or null.
 */
export function periodicSpike(series, { minLag = 4, maxLag = 60, minCorr = 0.6, minPeakRatio = 3 } = {}) {
  const n = series.length;
  const mean = series.reduce((a, b) => a + b, 0) / n;
  if (mean < 1) return null;
  const peak = Math.max(...series);
  if (peak < mean * minPeakRatio) return null;
  const centred = series.map((x) => x - mean);
  const denom = centred.reduce((a, b) => a + b * b, 0);
  if (denom === 0) return null;
  let best = null;
  for (let lag = minLag; lag <= Math.min(maxLag, n >> 1); lag++) {
    let num = 0;
    for (let i = 0; i + lag < n; i++) num += centred[i] * centred[i + lag];
    const corr = num / denom;
    if (corr >= minCorr && (!best || corr > best.corr)) best = { lag, corr };
  }
  return best;
}

/** Coefficient of variation of the gaps between request times: ~0 for a metronomic script, ~0.5+ for a human. */
export function gapCv(times) {
  if (times.length < 3) return Infinity;
  const gaps = [];
  for (let i = 1; i < times.length; i++) gaps.push(times[i] - times[i - 1]);
  const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length;
  if (mean <= 0) return 0;
  return Math.sqrt(gaps.reduce((a, g) => a + (g - mean) ** 2, 0) / gaps.length) / mean;
}

export const isLoopback = (ip) => /^127\./.test(ip) || ip === "::1" || ip === "::ffff:127.0.0.1";

const ipv4ToInt = (ip) => ip.split(".").reduce((a, b) => ((a << 8) | Number(b)) >>> 0, 0);
/** Allowlist entries are exact addresses or IPv4 CIDRs ("10.0.0.0/24"). */
export function inAllowlist(list, ip) { // kept for tests and one-off use; the detector uses compileAllowlist
  for (const e of list) {
    if (e === ip) return true;
    const m = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(e);
    if (m && /^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
      const bits = Number(m[2]);
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      if (((ipv4ToInt(ip) ^ ipv4ToInt(m[1])) & mask) === 0) return true;
    }
  }
  return false;
}

/** Pre-parses allowlist entries once; returns ip => boolean (exact match is a Set lookup, CIDRs are integer mask compares). */
export function compileAllowlist(list) {
  const exact = new Set(), nets = [];
  for (const e of list) {
    const m = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(e);
    if (!m) { exact.add(e); continue; }
    const bits = Math.min(32, Number(m[2]));
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    nets.push([ipv4ToInt(m[1]) & mask, mask]);
  }
  return (ip) => exact.has(ip) || (nets.length > 0 && /^\d+\.\d+\.\d+\.\d+$/.test(ip) && nets.some(([net, mask]) => (ipv4ToInt(ip) & mask) >>> 0 === net));
}

/** Loopback, RFC1918, link-local, CGNAT or IPv6 unique-local/link-local: addresses that must never be a customer origin, and the only peers trusted without a token. */
export function isPrivateIp(ip = "") {
  const a = ip.replace(/^::ffff:/, "");
  return a === "::1" || a === "::" || /^(0\.|127\.|10\.|192\.168\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|172\.(1[6-9]|2\d|3[01])\.)/.test(a) || /^f[cd][0-9a-f]{2}:|^fe[89ab][0-9a-f]:/i.test(a);
}
