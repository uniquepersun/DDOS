import { expect, test } from "bun:test";
import { createDetector } from "../shield/src/detector.js";
import { createMetrics } from "../shield/src/metrics.js";
import { openDb } from "../shield/src/db.js";

const cfg = { fpWideIps: 20, surgePathLimit: 6, limitOnly: [], maxTrackedIps: 100000, oddHourWarmTicks: 600, oddHourMinRps: 40, oddHourFactor: 5, regularMinReqs: 8, regularMinIps: 8, regularMaxCv: 0.3, strikeDecayMs: 600000, mlMinReqs: 15, mlThreshold: 0.8, windowMs: 5000, ipLimit: 20, softLimit: 8, blockTtlMs: 10000, maxBlockTtlMs: 40000, calmMs: 5000, globalRps: 1000 };

function setup() {
  const clock = { t: 1_000_000 };
  const now = () => clock.t;
  const metrics = createMetrics({ now });
  const d = createDetector({ cfg, metrics, db: openDb(":memory:"), now });
  return { clock, metrics, d };
}
const req = (ip, path = "/") => ({ ip, path, ua: "test" });

test("normal traffic is allowed", () => {
  const { d } = setup();
  for (let i = 0; i < 20; i++) expect(d.check(req("1.1.1.1")).action).toBe("allow");
});

test("an IP over the limit is blocked, then rejected cheaply", () => {
  const { d } = setup();
  let verdict;
  for (let i = 0; i < 21; i++) verdict = d.check(req("2.2.2.2"));
  expect(verdict).toMatchObject({ action: "block", rule: "ip_rate" });
  expect(d.isBlocked("2.2.2.2")).toBe(true);
  expect(d.check(req("2.2.2.2")).action).toBe("block");
  expect(d.check(req("3.3.3.3")).action).toBe("allow"); // other clients unaffected
});

test("blocks expire automatically and the incident closes (auto-recovery)", () => {
  const { d, clock } = setup();
  for (let i = 0; i < 21; i++) d.check(req("2.2.2.2"));
  expect(d.state.incident).not.toBeNull();
  clock.t += 11000;
  d.tick();
  expect(d.isBlocked("2.2.2.2")).toBe(false);
  clock.t += 6000;
  d.tick();
  expect(d.state.incident).toBeNull();
});

test("repeat offenders get escalating block time", () => {
  const { d, clock } = setup();
  const offend = () => { for (let i = 0; i < 21; i++) d.check(req("4.4.4.4")); };
  offend();
  expect(d.blocks()[0].ttlMs).toBe(10000);
  clock.t += 11000; d.tick();
  offend();
  expect(d.blocks()[0].ttlMs).toBe(20000);
});

test("many simultaneous offenders switch to under-attack mode with soft limits", () => {
  const { d } = setup();
  for (const ip of ["5.0.0.1", "5.0.0.2", "5.0.0.3"]) for (let i = 0; i < 21; i++) d.check(req(ip));
  expect(d.state.mode).toBe("under_attack");
  let v;
  for (let i = 0; i < 9; i++) v = d.check(req("6.6.6.6"));
  expect(v.action).toBe("limit");
});

test("repeated stalled connections are treated as slowloris", () => {
  const { d } = setup();
  d.slow("7.7.7.7", "slowloris");
  d.slow("7.7.7.7", "slowloris");
  expect(d.isBlocked("7.7.7.7")).toBe(false);
  d.slow("7.7.7.7", "slowloris");
  expect(d.blocks()[0]).toMatchObject({ ip: "7.7.7.7", rule: "slowloris" });
});

test("connection flood blocks the address", () => {
  const { d } = setup();
  d.connFlood("8.8.8.8", 99);
  expect(d.blocks()[0].rule).toBe("conn_flood");
});

test("hosts in one /24 are blocked together (IP range rule)", () => {
  const { d } = setup();
  const c = { ...cfg, subnetLimit: 60 };
  const clock = { t: 5_000_000 };
  const now = () => clock.t;
  const det = createDetector({ cfg: c, metrics: createMetrics({ now }), db: openDb(":memory:"), now });
  for (let host = 1; host <= 5; host++) for (let i = 0; i < 15; i++) det.check(req(`198.51.100.${host}`, `/p${i}`));
  expect(det.blocks().length).toBe(0); // each host is under the per-IP limit
  det.tick();
  expect(det.blocks().map((b) => b.rule)).toEqual(Array(5).fill("subnet_rate"));
});

test("botnet profile: many hosts, same UA, one endpoint", () => {
  const { d, clock } = setup();
  const cfg2 = { ...cfg, fpMinIps: 6, fpMinReqs: 90 };
  const now = () => clock.t;
  const det = createDetector({ cfg: cfg2, metrics: createMetrics({ now }), db: openDb(":memory:"), now });
  for (let host = 1; host <= 8; host++) for (let i = 0; i < 12; i++) det.check({ ip: `${host}.9.9.9`, path: "/api/search", ua: "evilbot/1.0" });
  det.tick();
  expect(det.blocks().length).toBe(8);
  expect(det.blocks()[0].rule).toBe("botnet_profile");
});

test("flash crowd (same UA, varied pages, modest rate) is NOT blocked", () => {
  const { clock } = setup();
  const now = () => clock.t;
  const det = createDetector({ cfg: { ...cfg, fpMinIps: 6, fpMinReqs: 90 }, metrics: createMetrics({ now }), db: openDb(":memory:"), now });
  for (let host = 1; host <= 12; host++) for (let i = 0; i < 12; i++) det.check({ ip: `${host}.8.8.8`, path: `/page${i}`, ua: "Mozilla/5.0 Chrome" });
  det.tick();
  expect(det.blocks().length).toBe(0);
});

test("endpoint surge versus learned baseline triggers under-attack mode", () => {
  const clock = { t: 9_000_000 };
  const now = () => clock.t;
  const det = createDetector({ cfg: { ...cfg, surgeMin: 100, surgeFactor: 5, ipLimit: 1000 }, metrics: createMetrics({ now }), db: openDb(":memory:"), now });
  // calm traffic teaches the baseline for /api/search (about 10 requests per window)
  for (let w = 0; w < 5; w++) {
    for (let i = 0; i < 10; i++) det.check({ ip: `10.0.${i}.1`, path: "/api/search", ua: "u" });
    det.tick();
    clock.t += 1000;
  }
  expect(det.state.mode).toBe("normal");
  for (let host = 0; host < 10; host++) for (let i = 0; i < 20; i++) det.check({ ip: `10.1.${host}.1`, path: "/api/search", ua: `u${host}` });
  det.tick();
  expect(det.state.mode).toBe("under_attack");
  expect(det.state.surgePaths[0].path).toBe("/api/search");
});

test("bursts repeating every 10 s raise a periodic_spike alert", () => {
  const clock = { t: 20_000_000 };
  const now = () => clock.t;
  const metrics = createMetrics({ now });
  const det = createDetector({ cfg, metrics, db: openDb(":memory:"), now });
  for (let s = 0; s < 130; s++) {
    const n = s % 10 === 0 ? 300 : 4;
    for (let i = 0; i < n; i++) metrics.recordRequest({ served: true, latencyMs: 1 });
    clock.t += 1000;
    det.tick();
  }
  expect(det.state.periodic?.lag).toBe(10);
  expect(metrics.recent(500).some((e) => e.kind === "alert" && e.rule === "periodic_spike")).toBe(true);
});

test("ML scorer blocks a repetitive client that stays under the rate limit, and spares a varied one", async () => {
  const { createMl } = await import("../shield/src/ml.js");
  const clock = { t: 1_000_000 };
  const now = () => clock.t;
  const db = openDb(":memory:");
  const c = { ...cfg, ipLimit: 60, mlThreshold: 0.8, mlMinReqs: 15 };
  const d = createDetector({ cfg: c, metrics: createMetrics({ now }), db, now, ml: createMl({ db, file: "/nonexistent", now }) });
  let bot;
  for (let i = 0; i < 40; i++) { clock.t += 20; bot = d.check(req("9.9.9.9", "/login")); }
  expect(bot).toMatchObject({ action: "block", rule: "ml_anomaly" });
  for (let i = 0; i < 30; i++) { clock.t += 150; expect(d.check(req("8.8.8.8", "/p/" + i)).action).toBe("allow"); }
});

test("reset closes an open incident with a sane recovery time", () => {
  const clock = { t: 1_000_000 };
  const now = () => clock.t;
  const db = openDb(":memory:");
  const d = createDetector({ cfg, metrics: createMetrics({ now }), db, now });
  for (let i = 0; i < 21; i++) d.check(req("2.2.2.2"));
  clock.t += 3000;
  d.reset();
  expect(db.query("SELECT recovery_ms FROM incidents").get().recovery_ms).toBeLessThan(60000);
});

test("allowlisted IPs are never blocked, however hard they hit", () => {
  const clock = { t: 1_000_000 };
  const now = () => clock.t;
  const d = createDetector({ cfg, metrics: createMetrics({ now }), db: openDb(":memory:"), now, allowlist: ["10.0.0.1"] });
  for (let i = 0; i < 500; i++) expect(d.check(req("10.0.0.1")).action).toBe("allow");
  expect(d.blocks().length).toBe(0);
});

test("repeat offenders get doubling block times capped at the maximum", () => {
  const { d, clock } = setup();
  const ttls = [];
  for (let round = 0; round < 5; round++) {
    for (let i = 0; i < 21; i++) d.check(req("5.5.5.5"));
    ttls.push(d.blocks()[0].ttlMs);
    clock.t += d.blocks()[0].ttlMs + 1;
    d.tick();
    clock.t += 6000; // let the request window drain
  }
  expect(ttls).toEqual([10000, 20000, 40000, 40000, 40000]);
});

test("unblock and reset are idempotent and safe on an idle detector", () => {
  const { d } = setup();
  expect(d.unblock("9.9.9.9")).toBe(false);
  d.reset();
  d.reset();
  expect(d.state.mode).toBe("normal");
});

test("odd inputs (empty UA, IPv6, missing path) never throw", () => {
  const { d } = setup();
  for (const r of [{ ip: "::1", path: "/", ua: "" }, { ip: "2001:db8::1", path: "", ua: undefined }, { ip: "", path: "/x", ua: "a" }])
    expect(() => { d.check(r); d.tick(); }).not.toThrow();
});

function withMl(extra = {}) {
  const clock = { t: 1_000_000 };
  const now = () => clock.t;
  const learned = [];
  const ml = { score: () => 0, learn: (ip, v, label, source) => learned.push({ ip, label, source }), reload() {} };
  const d = createDetector({ cfg: { ...cfg, ...extra }, metrics: createMetrics({ now }), db: openDb(":memory:"), now, ml });
  return { d, clock, learned };
}

test("manually unblocking an IP is learned as a false positive and forgives its strikes", () => {
  const { d, learned } = withMl();
  for (let i = 0; i < 21; i++) d.check(req("6.6.6.6"));
  expect(learned.filter((l) => l.label === 1).length).toBe(1);
  expect(d.unblock("6.6.6.6", "manual")).toBe(true);
  expect(learned.at(-1)).toMatchObject({ ip: "6.6.6.6", label: 0, source: "feedback" });
  for (let i = 0; i < 21; i++) d.check(req("6.6.6.6"));
  expect(d.blocks()[0].strikes).toBe(1); // strikes were reset, so no escalated TTL
});

test("heavy hitters of an endpoint surge are learned as attackers even if no rule blocked them", () => {
  const { d, clock, learned } = withMl({ surgeMin: 60, surgeFactor: 6, ipLimit: 1000, softLimit: 1000, subnetLimit: 100000, fpMinReqs: 100000 });
  for (let r = 0; r < 12; r++) for (let u = 0; u < 8; u++) { clock.t += 20; d.check(req(`7.${u}.0.1`, "/hot")); }
  d.tick();
  const hits = learned.filter((l) => l.source === "surge");
  expect(hits.length).toBe(8);
  expect(hits.every((l) => l.label === 1)).toBe(true);
  d.tick();
  expect(learned.filter((l) => l.source === "surge").length).toBe(8); // labelled once per surge, not every tick
});

test("a crowd of metronomic clients on one page is blocked even at modest per-host volume", () => {
  const { d, clock } = setup();
  const c = { ...cfg, ipLimit: 1000, softLimit: 1000, subnetLimit: 100000, fpMinReqs: 100000, surgeMin: 100000 };
  const det = createDetector({ cfg: c, metrics: createMetrics({ now: () => clock.t }), db: openDb(":memory:"), now: () => clock.t });
  for (let r = 0; r < 10; r++) { for (let u = 0; u < 10; u++) det.check({ ip: `97.${u}.0.1`, path: "/hot", ua: "ua" + u }); clock.t += 400; }
  det.tick();
  expect(det.blocks().length).toBe(10);
  expect(det.blocks()[0].rule).toBe("regular_botnet");
});

test("humans browsing varied pages, and a small group of steady API clients, are not caught by the regularity rule", () => {
  const { clock } = setup();
  const c = { ...cfg, ipLimit: 1000, softLimit: 1000, subnetLimit: 100000, fpMinReqs: 100000, surgeMin: 100000 };
  const det = createDetector({ cfg: c, metrics: createMetrics({ now: () => clock.t }), db: openDb(":memory:"), now: () => clock.t });
  for (let r = 0; r < 10; r++) {
    for (let u = 0; u < 10; u++) det.check({ ip: `98.${u}.0.1`, path: "/p" + ((u + r) % 7), ua: "h" }); // varied pages, steady timing
    for (let u = 0; u < 5; u++) det.check({ ip: `99.${u}.0.1`, path: "/api/products", ua: "client" }); // only 5 steady clients
    clock.t += 400;
  }
  det.tick();
  expect(det.blocks().length).toBe(0);
});

import { inAllowlist } from "../shield/src/rules.js";

test("allowlist accepts exact IPs and IPv4 CIDRs", () => {
  expect(inAllowlist(["10.1.2.0/24"], "10.1.2.77")).toBe(true);
  expect(inAllowlist(["10.1.2.0/24"], "10.1.3.1")).toBe(false);
  expect(inAllowlist(["1.2.3.4"], "1.2.3.4")).toBe(true);
  expect(inAllowlist(["0.0.0.0/0"], "8.8.8.8")).toBe(true);
});

test("loopback (the proxy's own address) is never blocked, even when spoofed into a flood", () => {
  const clock = { t: 1_000_000 };
  const now = () => clock.t;
  const d = createDetector({ cfg, metrics: createMetrics({ now }), db: openDb(":memory:"), now });
  for (let i = 0; i < 100; i++) expect(d.check(req("127.0.0.1")).action).toBe("allow");
  expect(d.blocks().length).toBe(0);
});

test("strikes decay after quiet time, so an old block does not escalate a new one forever", () => {
  const { d, clock } = setup();
  for (let i = 0; i < 21; i++) d.check(req("5.5.5.5"));
  clock.t += 700000; // longer than strikeDecayMs (10 min)
  d.tick();
  for (let i = 0; i < 21; i++) d.check(req("5.5.5.5"));
  expect(d.blocks()[0].strikes).toBe(1);
});

test("a long-lived block does not hold the site in attack mode once triggers stop", () => {
  const { d, clock } = setup();
  for (let r = 0; r < 4; r++) for (let u = 0; u < 5; u++) for (let i = 0; i < 21; i++) d.check(req(`4.4.${r}.${u}`));
  expect(d.state.mode).toBe("under_attack");
  clock.t += 6000; // calmMs is 5s in this config; blocks (10s+) are still active
  d.tick();
  expect(d.blocks().length).toBeGreaterThan(0);
  expect(d.state.mode).toBe("normal");
});

test("baseline memory is capped under a unique-path spray", () => {
  const { d, clock } = setup();
  for (let i = 0; i < 3000; i++) { d.check(req(`3.3.${i % 200}.${i % 250}`, "/spray" + i)); if (i % 50 === 0) { clock.t += 1000; d.tick(); } }
  expect(d.baselineSize?.() ?? 0).toBeLessThanOrEqual(2000);
});

test("perf guard: a tick over thousands of tracked IPs stays fast", () => {
  const clock = { t: 1_000_000 };
  const now = () => clock.t;
  const d = createDetector({ cfg: { ...cfg, ipLimit: 1e9 }, metrics: createMetrics({ now }), db: openDb(":memory:"), now });
  for (let i = 0; i < 5000; i++) { clock.t += 0.1; d.check({ ip: `${i >> 8}.${i & 255}.1.9`, path: "/p" + (i % 30), ua: "u" + (i % 7) }); }
  const a = performance.now();
  d.tick();
  expect(performance.now() - a).toBeLessThan(200);
});

test("odd-hour rule: a burst far above this hour's learned rate raises an incident, a normal rate does not", () => {
  const clock = { t: new Date(2026, 0, 5, 3, 0, 0).getTime() }; // 03:00 local
  const now = () => clock.t;
  const metrics = createMetrics({ now });
  const d = createDetector({ cfg: { ...cfg, oddHourWarmTicks: 20, oddHourMinRps: 40, oddHourFactor: 5, globalRps: 1e9 }, metrics, db: openDb(":memory:"), now });
  const events = [];
  metrics.subscribe((e) => events.push(e));
  for (let i = 0; i < 30; i++) { for (let k = 0; k < 2; k++) metrics.recordRequest({ served: true, latencyMs: 1 }); clock.t += 1000; d.tick(); } // ~2 req/s, quiet night
  expect(events.some((e) => e.rule === "odd_hour_spike")).toBe(false);
  for (let i = 0; i < 4; i++) { for (let k = 0; k < 300; k++) metrics.recordRequest({ served: true, latencyMs: 1 }); clock.t += 1000; d.tick(); } // 300 req/s at 3am
  expect(events.some((e) => e.rule === "odd_hour_spike")).toBe(true);
  expect(d.state.incident?.types.has("odd_hour_spike")).toBe(true);
});

test("long-period rule: a burst every 10 minutes is found on the coarse hour-long series", () => {
  const clock = { t: 1_000_000 };
  const now = () => clock.t;
  const metrics = createMetrics({ now });
  const d = createDetector({ cfg: { ...cfg, globalRps: 1e9, oddHourMinRps: 1e9 }, metrics, db: openDb(":memory:"), now });
  const events = [];
  metrics.subscribe((e) => events.push(e));
  for (let s = 0; s < 3600; s++) {
    const burst = s % 600 < 20; // 20 s burst every 10 minutes
    for (let k = 0; k < (burst ? 50 : 1); k++) metrics.recordRequest({ served: true, latencyMs: 1 });
    clock.t += 1000;
    d.tick();
  }
  const hit = events.find((e) => e.rule === "periodic_spike" && /long window/.test(e.detail));
  expect(hit).toBeTruthy();
  expect(hit.detail).toMatch(/every ~(5\d\d|6\d\d)s/);
});

import { compileAllowlist } from "../shield/src/rules.js";

test("compiled allowlist matches exact IPs and CIDRs like inAllowlist", () => {
  const ok = compileAllowlist(["1.2.3.4", "10.1.2.0/24", "::1"]);
  expect(ok("1.2.3.4")).toBe(true);
  expect(ok("10.1.2.200")).toBe(true);
  expect(ok("10.1.3.1")).toBe(false);
  expect(ok("::1")).toBe(true);
  expect(compileAllowlist([])("8.8.8.8")).toBe(false);
});

test("per-source tracking is capped and evicts the oldest", () => {
  const clock = { t: 1_000_000 };
  const now = () => clock.t;
  const d = createDetector({ cfg: { ...cfg, maxTrackedIps: 100 }, metrics: createMetrics({ now }), db: openDb(":memory:"), now });
  for (let i = 0; i < 1000; i++) d.check(req(`11.${i >> 8}.${i & 255}.1`));
  expect(d.trackedIps()).toBeLessThanOrEqual(100);
});

test("perf guard: a botnet-wide rule blocking thousands of hosts in one tick stays fast", () => {
  const clock = { t: 1_000_000 };
  const now = () => clock.t;
  const d = createDetector({ cfg: { ...cfg, ipLimit: 1e9, softLimit: 1e9 }, metrics: createMetrics({ now }), db: openDb(":memory:"), now });
  for (let k = 0; k < 12; k++) for (let i = 0; i < 3000; i++) { clock.t += 0.01; d.check({ ip: `12.${i >> 8}.${i & 255}.7`, path: "/p", ua: "BotNet/1.0" }); }
  const a = performance.now();
  d.tick();
  expect(d.blocks().length).toBe(3000);
  expect(performance.now() - a).toBeLessThan(1500);
});

test("botnet profile groups by full browser fingerprint: same UA but different language/headers is a different profile", () => {
  const clock = { t: 1_000_000 };
  const now = () => clock.t;
  const mk = () => createDetector({ cfg: { ...cfg, ipLimit: 1e9, softLimit: 1e9, fpMinIps: 6, fpMinReqs: 90, subnetLimit: 1e9 }, metrics: createMetrics({ now }), db: openDb(":memory:"), now });
  const same = mk(), varied = mk();
  for (let r = 0; r < 15; r++) for (let u = 0; u < 8; u++) {
    clock.t += 7;
    same.check({ ip: `13.${u}.0.1`, path: "/p", ua: "Bot", fp: "Bot|en|*/*|5" });
    varied.check({ ip: `13.${u}.0.1`, path: "/p", ua: "Bot", fp: `Bot|lang${u}|*/*|${u}` }); // each host looks different
  }
  same.tick(); varied.tick();
  expect(same.blocks().some((b) => b.rule === "botnet_profile")).toBe(true);
  expect(varied.blocks().some((b) => b.rule === "botnet_profile")).toBe(false);
});

test("limit-only hosts are throttled with 429-style verdicts but never blocked or striked", () => {
  const clock = { t: 1_000_000 };
  const now = () => clock.t;
  const d = createDetector({ cfg: { ...cfg, limitOnly: ["10.9.0.0/24"] }, metrics: createMetrics({ now }), db: openDb(":memory:"), now, protect: () => false });
  let last;
  for (let i = 0; i < 40; i++) last = d.check(req("10.9.0.5"));
  expect(last).toMatchObject({ action: "limit", rule: "ip_rate" });
  expect(d.blocks().length).toBe(0);
  for (let i = 0; i < 40; i++) last = d.check(req("11.9.0.5"));
  expect(last.action).toBe("block"); // everyone else is still blocked
});

// ---- regression tests for the red-team report ----

test("attack mode is not ended while requests are still being throttled", () => {
  const { d, clock } = setup();
  for (let r = 0; r < 3; r++) for (let i = 0; i < 21; i++) d.check(req(`4.4.4.${r}`)); // three blocks: under attack
  expect(d.state.mode).toBe("under_attack");
  for (let s = 0; s < 14; s++) { // a client sitting just above the soft limit for 14 s (calmMs is 5 s)
    for (let k = 0; k < 3; k++) { clock.t += 333; d.check(req("9.9.9.9")); } // ~3/s: above the soft limit (8 per window), below the block limit (20)
    d.tick();
  }
  expect(d.isBlocked("9.9.9.9")).toBe(false); // it is being throttled, not blocked
  expect(d.state.mode).toBe("under_attack");
  for (let s = 0; s < 8; s++) { clock.t += 1000; d.tick(); } // traffic stops: now it may recover
  expect(d.state.mode).toBe("normal");
});

test("a confirmed surge page is rationed per client while under attack, other pages are not", () => {
  const clock = { t: 1_000_000 };
  const now = () => clock.t;
  const d = createDetector({ cfg: { ...cfg, ipLimit: 1000, softLimit: 1000, subnetLimit: 1e9, fpMinReqs: 1e9, surgeMin: 60, surgeFactor: 6, surgePathLimit: 6 }, metrics: createMetrics({ now }), db: openDb(":memory:"), now, protect: () => false });
  for (let r = 0; r < 12; r++) for (let u = 0; u < 10; u++) { clock.t += 5; d.check({ ip: `21.${u}.0.1`, path: "/hot", ua: `u${u}` }); }
  d.tick();
  expect(d.state.mode).toBe("under_attack");
  expect(d.state.surgePaths.map((s) => s.path)).toContain("/hot");
  const verdicts = [];
  for (let i = 0; i < 9; i++) { clock.t += 5; verdicts.push(d.check({ ip: "22.0.0.1", path: "/hot", ua: "x" })); }
  expect(verdicts.filter((v) => v.action === "limit" && v.rule === "surge_limit").length).toBeGreaterThan(0);
  expect(verdicts[0].action).toBe("allow"); // the first few are fine
  expect(d.check({ ip: "22.0.0.2", path: "/quiet", ua: "x" }).action).toBe("allow"); // elsewhere on the site nothing changes
});

test("a very wide same-fingerprint botnet is caught even when every host stays under the per-host floor", () => {
  const mk = () => {
    const clock = { t: 1_000_000 };
    const now = () => clock.t;
    return { clock, d: createDetector({ cfg: { ...cfg, ipLimit: 1000, softLimit: 1000, subnetLimit: 1e9, fpMinIps: 6, fpMinReqs: 90, fpWideIps: 20, regularMinReqs: 1000, surgeMin: 1e9, mlMinReqs: 1000 }, metrics: createMetrics({ now }), db: openDb(":memory:"), now, protect: () => false }) };
  };
  const hit = ({ clock, d }, hosts) => { for (let r = 0; r < 7; r++) for (let u = 0; u < hosts; u++) { clock.t += 3 + (u % 5); d.check({ ip: `23.${u >> 8}.${u & 255}.1`, path: "/", ua: "Bot/1", fp: "Bot|en|*|1" }); } };
  const wide = mk(), narrow = mk();
  hit(wide, 30); hit(narrow, 10); // 30 hosts x 7 requests vs 10 hosts x 7 requests
  wide.d.tick(); narrow.d.tick();
  expect(wide.d.blocks().filter((b) => b.rule === "botnet_profile").length).toBe(30);
  expect(narrow.d.blocks().length).toBe(0); // a small group of light users is left alone
});

test("a /24 flood spread thin over many hosts is caught, including through IPv4-mapped IPv6 addresses", () => {
  const mk = () => { const clock = { t: 1_000_000 }; const now = () => clock.t; return { clock, d: createDetector({ cfg: { ...cfg, ipLimit: 1000, softLimit: 1000, subnetLimit: 200, fpMinReqs: 1e9, regularMinReqs: 1000, surgeMin: 1e9, mlMinReqs: 1000 }, metrics: createMetrics({ now }), db: openDb(":memory:"), now, protect: () => false }) }; };
  const thin = mk(), mapped = mk();
  for (let r = 0; r < 4; r++) for (let u = 1; u <= 60; u++) { thin.clock.t += 7; thin.d.check({ ip: `198.51.210.${u}`, path: "/p" + r, ua: "u" + u }); } // 60 hosts x 4 requests
  for (let r = 0; r < 22; r++) for (let u = 1; u <= 10; u++) { mapped.clock.t += 7; mapped.d.check({ ip: `::ffff:198.51.200.${u}`, path: "/p" + (r % 5), ua: "u" + u }); }
  thin.d.tick(); mapped.d.tick();
  expect(thin.d.blocks().filter((b) => b.rule === "subnet_rate").length).toBe(60);
  expect(mapped.d.blocks().filter((b) => b.rule === "subnet_rate").length).toBe(10);
});

test("only clearly low-rate clients are sampled as normal: a path-spraying client at high rate is never labelled calm", () => {
  const clock = { t: 1_000_000 };
  const now = () => clock.t;
  const learned = [];
  const ml = { score: () => 0.1, learn: (ip, v, label, source) => learned.push({ ip, label, source }), reload() {} };
  const d = createDetector({ cfg: { ...cfg, ipLimit: 60, softLimit: 1000, mlMinReqs: 1000 }, metrics: createMetrics({ now }), db: openDb(":memory:"), now, ml, protect: () => false });
  for (let i = 0; i < 50; i++) { clock.t += 80; d.check({ ip: "30.0.0.1", path: "/rand/" + i, ua: "spray" }); } // 50 unique paths in 4 s
  for (let i = 0; i < 6; i++) { clock.t += 500; d.check({ ip: "30.0.0.2", path: "/p" + (i % 3), ua: "human" }); } // an ordinary visitor
  for (let k = 0; k < 4; k++) d.tick();
  const calm = learned.filter((l) => l.source === "calm").map((l) => l.ip);
  expect(calm).toContain("30.0.0.2");
  expect(calm).not.toContain("30.0.0.1");
});
