// All tunables in one place. Override with env vars, e.g. SHIELD_PORT=8081.
// a non-numeric env var must not become NaN (every comparison with NaN is false, which silently disables limits)
const num = (k, d) => {
  const v = Number(process.env[k]);
  return process.env[k] !== undefined && Number.isFinite(v) ? v : d;
};
const str = (k, d) => process.env[k] ?? d;

export const config = {
  proxyPort: num("SHIELD_PORT", 8080),
  dashboardPort: num("DASHBOARD_PORT", 8000),
  upstreams: str("UPSTREAMS", "127.0.0.1:9001,127.0.0.1:9002").split(","),
  modelPath: str("MODEL_PATH", "data/model.json"),
  dashboardToken: str("DASHBOARD_TOKEN", ""), // if set, unblock/reset need header x-token
  retentionHours: num("RETENTION_HOURS", 24),
  dbPath: str("DB_PATH", "data/shield.db"),
  logDir: str("LOG_DIR", "data/logs"),
  // X-Forwarded-For is client-controlled. Off by default; set TRUST_XFF=1 only for a one-laptop demo, or behind a proxy listed in TRUSTED_PROXIES.
  trustXff: str("TRUST_XFF", "0") === "1",
  trustedProxies: str("TRUSTED_PROXIES", "").split(",").map((x) => x.trim()).filter(Boolean),
  allowlist: str("ALLOWLIST", "").split(",").map((x) => x.trim()).filter(Boolean),
  serverLocation: { name: str("SERVER_CITY", "Bengaluru"), lat: num("SERVER_LAT", 12.97), lng: num("SERVER_LNG", 77.59) },
  detector: {
    windowMs: num("WINDOW_MS", 5000),
    ipLimit: num("IP_LIMIT", 60), // requests per window before an IP is blocked
    softLimit: num("SOFT_LIMIT", 25), // per-IP limit while under attack (429 above it)
    subnetLimit: num("SUBNET_LIMIT", 200), // requests per window from one /24 (with >=3 hosts)
    fpMinIps: num("FP_MIN_IPS", 6), // hosts sharing one user-agent before it counts as a botnet profile
    fpMinReqs: num("FP_MIN_REQS", 150),
    surgeMin: num("SURGE_MIN", 120), // requests per window to one path before it can count as a surge
    surgeFactor: num("SURGE_FACTOR", 6), // ...and this many times its learned baseline
    regularMinReqs: num("REGULAR_MIN_REQS", 8), // requests per host in the window before its timing is judged
    regularMinIps: num("REGULAR_MIN_IPS", 8), // hosts that must act metronomically on one page at once
    regularMaxCv: num("REGULAR_MAX_CV", 0.3), // gap variation below this = scripted
    maxConnsPerIp: num("MAX_CONNS_PER_IP", 40),
    strikeDecayMs: num("STRIKE_DECAY_MS", 600000), // quiet time after which a host's repeat-offender count resets
    blockTtlMs: num("BLOCK_TTL_MS", 60000),
    maxBlockTtlMs: num("MAX_BLOCK_TTL_MS", 600000),
    calmMs: num("CALM_MS", 10000), // quiet time before leaving under-attack mode
    mlThreshold: num("ML_THRESHOLD", 0.8), // anomaly score above which an IP is blocked
    mlMinReqs: num("ML_MIN_REQS", 15), // ignore IPs with fewer requests in the window
    globalRps: num("GLOBAL_RPS", 300),
  },
  maxUpstreamInflight: num("MAX_UPSTREAM_INFLIGHT", 200), // concurrent backend calls before answering 503
  headerTimeoutMs: num("HEADER_TIMEOUT_MS", 4000),
  bodyTimeoutMs: num("BODY_TIMEOUT_MS", 5000),
};
