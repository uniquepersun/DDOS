import { expect, test } from "bun:test";
import { subnetOf, topShare, entropy, ewma, periodicSpike, gapCv } from "../shield/src/rules.js";

test("subnetOf groups IPv4 by /24", () => {
  expect(subnetOf("203.0.113.7")).toBe("203.0.113.0/24");
  expect(subnetOf("::1")).toBe("::1");
});

test("topShare and entropy separate bots from browsing humans", () => {
  const bot = new Map([["/api/search", 98], ["/", 2]]);
  const human = new Map([["/", 3], ["/a", 3], ["/b", 2], ["/c", 2]]);
  expect(topShare(bot)).toBeGreaterThan(0.9);
  expect(topShare(human)).toBeLessThan(0.5);
  expect(entropy(bot)).toBeLessThan(entropy(human));
});

test("ewma moves towards new value", () => {
  expect(ewma(undefined, 10)).toBe(10);
  expect(ewma(10, 20, 0.5)).toBe(15);
});

test("periodicSpike finds a burst every 10 seconds", () => {
  const series = Array.from({ length: 120 }, (_, i) => (i % 10 === 0 ? 200 : 5));
  expect(periodicSpike(series)?.lag).toBe(10);
});

test("periodicSpike ignores steady and random traffic", () => {
  expect(periodicSpike(Array(120).fill(50))).toBeNull();
  let seed = 3;
  const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  expect(periodicSpike(Array.from({ length: 120 }, () => 20 + rnd() * 10))).toBeNull();
});

test("gapCv separates scripted from human timing", () => {
  expect(gapCv([0, 400, 800, 1200, 1600])).toBeLessThan(0.01);
  expect(gapCv([0, 150, 1400, 1700, 3600, 3700])).toBeGreaterThan(0.6);
  expect(gapCv([0, 5])).toBe(Infinity);
});
