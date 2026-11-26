import { expect, test } from "bun:test";
import { createMetrics } from "../shield/src/metrics.js";
import { locate } from "../shield/src/geo.js";

test("metrics count served/blocked and compute rps and latency", () => {
  let t = 10_000;
  const m = createMetrics({ now: () => t });
  for (let i = 0; i < 10; i++) m.recordRequest({ served: true, latencyMs: i + 1 });
  m.recordRequest({ blocked: true });
  t += 1000;
  expect(m.counters).toMatchObject({ requests: 11, served: 10, blocked: 1 });
  expect(m.rps(1)).toBe(11);
  expect(m.latencyStats().avg).toBeCloseTo(5.5);
});

test("event feed notifies subscribers and keeps a bounded ring", () => {
  const m = createMetrics({ ringSize: 3 });
  const seen = [];
  const off = m.subscribe((e) => seen.push(e.kind));
  for (const k of ["a", "b", "c", "d"]) m.emit({ kind: k });
  off();
  m.emit({ kind: "e" });
  expect(seen).toEqual(["a", "b", "c", "d"]);
  expect(m.recent().map((e) => e.kind)).toEqual(["c", "d", "e"]);
});

test("geo is deterministic", () => {
  expect(locate("10.0.0.5")).toEqual(locate("10.0.0.5"));
});
