// All tunables in one place. Override with env vars, e.g. SHIELD_PORT=8081.
// a non-numeric env var must not become NaN (every comparison with NaN is false, which silently disables limits)
const num = (k, d) => {
  const v = Number(process.env[k]);
  return process.env[k] !== undefined && Number.isFinite(v) ? v : d;
};
const str = (k, d) => process.env[k] ?? d;

export const config = {
  proxyPort: num("SHIELD_PORT", 8080), // public port of the protected site
  dashboardPort: num("DASHBOARD_PORT", 8000),
  dashboardHost: str("DASHBOARD_HOST", "0.0.0.0"), // interface for the dashboard/API; "::" accepts IPv6 too (needed for Fly's private network between nodes) // dashboard + JSON API (keep on the LAN)
  upstreams: str("UPSTREAMS", "127.0.0.1:9001,127.0.0.1:9002").split(",").map((x) => x.trim()).filter(Boolean), // default backends for unregistered hosts (set empty in multi-site mode)
  nft: str("NFT", "0") === "1", // kernel-level blocking with nftables (Linux, needs CAP_NET_ADMIN)
  modelPath: str("MODEL_PATH", "data/model.json"), // ML weights; hot-reloaded when ml/train.py rewrites it
  dashboardToken: str("DASHBOARD_TOKEN", ""), // if set, unblock/reset need header x-token
  retentionHours: num("RETENTION_HOURS", 24), // how long request/feature rows are kept
  reportRetentionDays: num("REPORT_RETENTION_DAYS", 30), // how long incidents and their blocks are kept for the report page (request rows follow RETENTION_HOURS)
  geoDb: str("GEO_DB", ""), // geolocation database built by scripts/geo-download.js (e.g. data/geo/geo.bin); empty = fake demo cities. Costs ~100 MB RAM
  dbPath: str("DB_PATH", "data/shield.db"), // SQLite file
  logDir: str("LOG_DIR", "data/logs"), // JSON-lines logs with size rotation
  // X-Forwarded-For is client-controlled. Off by default; set TRUST_XFF=1 only for a one-laptop demo, or behind a proxy listed in TRUSTED_PROXIES.
  trustXff: str("TRUST_XFF", "0") === "1", // honour X-Forwarded-For (demo / behind own proxy only)
  clientIpHeader: str("CLIENT_IP_HEADER", ""), // e.g. Fly-Client-IP: header carrying the real client address, honoured only from trusted peers
  trustPrivatePeers: str("TRUST_PRIVATE_PEERS", "0") === "1", // peers on private/loopback addresses are our own platform proxy (Fly, Caddy, a load balancer)
  allowPrivateOrigins: str("ALLOW_PRIVATE_ORIGINS", "0") === "1", // allow registered sites whose origin is on a private network (LAN demo only)
  maxOpenConns: num("MAX_OPEN_CONNS", 20000), // total simultaneous connections before new ones are dropped (protects file descriptors and memory)
  maxBodyBytes: num("MAX_BODY_BYTES", 1048576), // largest request body buffered and forwarded (larger gets 413)
  maxResponseBytes: num("MAX_RESPONSE_BYTES", 10485760), // largest origin response buffered (larger gets 502; keep downloads/video off the protected host)
  originSecret: str("ORIGIN_SECRET", ""), // if set, sent to origins as header X-Shield-Secret so they can refuse traffic that bypasses the shield
  alertWebhookUrl: str("ALERT_WEBHOOK_URL", ""), // Slack / Discord / any JSON webhook that receives attack-started, attack-ended and anomaly messages (a secret: set it with `fly secrets set`)
  alertName: str("ALERT_NAME", str("SERVER_CITY", "Bengaluru")), // label in the alert text; set it when several shields report to one channel
  budgetEgressGb: num("BUDGET_EGRESS_GB", 0), // 0 = off. Monthly outbound data cap: at the cap the shield answers 503 and stops its own Fly machine (Fly has no spending limit of its own)
  flyApiToken: str("FLY_API_TOKEN", ""), // lets the budget guard stop this machine: `fly tokens create deploy -a <app>`, set as a secret
  flyAppName: str("FLY_APP_NAME", ""), // set by Fly on every machine
  flyMachineId: str("FLY_MACHINE_ID", ""), // set by Fly on every machine
  publicHost: str("PUBLIC_HOST", process.env.FLY_APP_NAME ? `${process.env.FLY_APP_NAME}.fly.dev` : ""), // the shield's public hostname, shown in the dashboard for DNS instructions (derived on Fly)
  peers: str("PEERS", "").split(",").map((x) => x.trim()).filter(Boolean), // other shield nodes' dashboard/API URLs (http://node-b:8000); sites and blocks are shared with them
  peerSyncMs: num("PEER_SYNC_MS", 3000), // how often to pull from peers
  originTimeoutMs: num("ORIGIN_TIMEOUT_MS", 10000), // give up on a slow origin after this
  trustedProxies: str("TRUSTED_PROXIES", "").split(",").map((x) => x.trim()).filter(Boolean), // proxies whose X-Forwarded-For hops are skipped
  allowlist: str("ALLOWLIST", "").split(",").map((x) => x.trim()).filter(Boolean), // IPs / IPv4 CIDRs that are never blocked
  serverLocation: { name: str("SERVER_CITY", "Bengaluru"), lat: num("SERVER_LAT", 12.97), lng: num("SERVER_LNG", 77.59) }, // where the globe draws the server
  detector: {
    windowMs: num("WINDOW_MS", 5000), // sliding window every per-IP rule looks at
    ipLimit: num("IP_LIMIT", 60), // requests per window before an IP is blocked
    softLimit: num("SOFT_LIMIT", 25), // per-IP limit while under attack (429 above it)
    subnetLimit: num("SUBNET_LIMIT", 200), // requests per window from one /24 (with >=3 hosts)
    fpMinIps: num("FP_MIN_IPS", 6), // hosts sharing one user-agent before it counts as a botnet profile
    fpMinReqs: num("FP_MIN_REQS", 150), // total requests from the shared-profile group before it is blocked
    surgeMin: num("SURGE_MIN", 120), // requests per window to one path before it can count as a surge
    surgeFactor: num("SURGE_FACTOR", 6), // ...and this many times its learned baseline
    fpWideIps: num("FP_WIDE_IPS", 20), // a same-fingerprint group this wide is judged on 5 requests per host instead of 10
    surgePathLimit: num("SURGE_PATH_LIMIT", 6), // per-client requests to a confirmed surge page per window while under attack (429 above it)
    regularMinReqs: num("REGULAR_MIN_REQS", 8), // requests per host in the window before its timing is judged
    regularMinIps: num("REGULAR_MIN_IPS", 8), // hosts that must act metronomically on one page at once
    regularMaxCv: num("REGULAR_MAX_CV", 0.3), // gap variation below this = scripted
    oddHourMinRps: num("ODD_HOUR_MIN_RPS", 40), // ignore odd-hour spikes below this many requests/s
    oddHourFactor: num("ODD_HOUR_FACTOR", 5), // spike = this many times the usual rate for the current hour
    oddHourWarmTicks: num("ODD_HOUR_WARM_TICKS", 600), // seconds of calm data an hour needs before it is trusted as a baseline
    maxTrackedIps: num("MAX_TRACKED_IPS", 100000), // per-source state cap (oldest evicted); bounds RAM under spoofed floods
    limitOnly: str("LIMIT_ONLY", "").split(",").map((x) => x.trim()).filter(Boolean), // IPs / IPv4 CIDRs that are throttled (429) but never blocked, e.g. internal services
    maxConnsPerIp: num("MAX_CONNS_PER_IP", 40), // simultaneous connections per source before a connection-flood block
    strikeDecayMs: num("STRIKE_DECAY_MS", 600000), // quiet time after which a host's repeat-offender count resets
    blockTtlMs: num("BLOCK_TTL_MS", 60000), // first block lasts this long; doubles per repeat offence
    maxBlockTtlMs: num("MAX_BLOCK_TTL_MS", 600000), // cap on the escalating block time
    calmMs: num("CALM_MS", 10000), // quiet time before leaving under-attack mode
    mlThreshold: num("ML_THRESHOLD", 0.8), // anomaly score above which an IP is blocked
    mlMinReqs: num("ML_MIN_REQS", 15), // ignore IPs with fewer requests in the window
    globalRps: num("GLOBAL_RPS", 300), // total requests/s above which under-attack mode starts
  },
  maxUpstreamInflight: num("MAX_UPSTREAM_INFLIGHT", 200), // concurrent backend calls before answering 503
  headerTimeoutMs: num("HEADER_TIMEOUT_MS", 4000), // slowloris: headers must arrive within this
  bodyTimeoutMs: num("BODY_TIMEOUT_MS", 5000), // slow POST: body must arrive within this
};
