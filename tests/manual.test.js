import { expect, test } from "bun:test";
import { openDb } from "../shield/src/db.js";
import { createMetrics } from "../shield/src/metrics.js";
import { createDetector } from "../shield/src/detector.js";
import { config } from "../shield/src/config.js";

const mk = (db, clock) => createDetector({ cfg: config.detector, metrics: createMetrics(), db, now: () => clock.t, protect: () => false });
const req = (d, ip) => d.check({ ip, path: "/", ua: "x", fp: "x", method: "GET", headers: {} });

test("manual block: refuses without incident or attack mode, expires, survives a restart, can be released", () => {
  const db = openDb(":memory:"), clock = { t: 1_000_000 };
  const d = mk(db, clock);
  const r = d.manualBlock("203.0.113.9", 30, "scraper");
  expect(r.expiresAt).toBe(1_000_000 + 30 * 60000);
  expect(req(d, "203.0.113.9")).toMatchObject({ action: "block", rule: "manual" });
  expect(d.state.incident).toBeNull();
  expect(d.state.mode).toBe("normal");
  expect(d.blocks()[0].detail).toBe("scraper");
  const again = mk(db, clock); // process restart
  expect(req(again, "203.0.113.9").action).toBe("block");
  clock.t += 31 * 60000;
  again.tick();
  expect(req(again, "203.0.113.9").action).toBe("allow");
  d.manualBlock("203.0.113.10", 99999);
  expect(d.blocks().find((b) => b.ip === "203.0.113.10").ttlMs).toBe(10080 * 60000); // capped at 7 days
  expect(d.unblock("203.0.113.10", "manual")).toBe(true);
  expect(() => d.manualBlock("not-an-ip")).toThrow("not an IP");
});

test("trusted addresses: never blocked, unblocked when trusted, persisted, wide ranges refused", () => {
  const db = openDb(":memory:"), clock = { t: 5_000_000 };
  const d = mk(db, clock);
  d.manualBlock("198.51.100.7");
  d.trust("198.51.100.0/24");
  expect(d.isBlocked("198.51.100.7")).toBe(false);
  expect(() => d.manualBlock("198.51.100.8")).toThrow("trusted");
  expect(() => d.trust("0.0.0.0/0")).toThrow();
  expect(() => d.trust("10.0.0.0/8")).toThrow();
  expect(mk(db, clock).trusted()).toEqual(["198.51.100.0/24"]);
  expect(d.untrust("198.51.100.0/24")).toBe(true);
  expect(d.untrust("198.51.100.0/24")).toBe(false);
  expect(() => mk(db, clock).manualBlock("198.51.100.8")).not.toThrow();
});
