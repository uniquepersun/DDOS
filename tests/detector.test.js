import { expect, test } from "bun:test";
import { createDetector } from "../shield/src/detector.js";
import { createMetrics } from "../shield/src/metrics.js";
import { openDb } from "../shield/src/db.js";

const cfg = { windowMs: 5000, ipLimit: 20, softLimit: 8, blockTtlMs: 10000, maxBlockTtlMs: 40000, calmMs: 5000, globalRps: 1000 };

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
