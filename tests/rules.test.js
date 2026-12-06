import { expect, test } from "bun:test";
import { subnetOf, normalizeIp, isLoopback, compileAllowlist, topShare, entropy, ewma, periodicSpike, gapCv } from "../shield/src/rules.js";

test("subnetOf groups IPv4 by /24 and IPv6 by /64, and sees through IPv4-mapped spellings", () => {
  expect(subnetOf("203.0.113.7")).toBe("203.0.113.0/24");
  expect(subnetOf("::ffff:203.0.113.7")).toBe("203.0.113.0/24");
  expect(subnetOf("0:0:0:0:0:ffff:203.0.113.200")).toBe("203.0.113.0/24");
  expect(subnetOf("2001:db8:1:2::5")).toBe("2001:db8:1:2::/64");
  expect(subnetOf("2001:DB8:1:2:aaaa:bbbb:cccc:dddd")).toBe("2001:db8:1:2::/64");
  expect(subnetOf("not an ip")).toBe("not an ip");
});

test("loopback and allowlist checks cannot be dodged by an alternative spelling of the same address", () => {
  for (const ip of ["127.0.0.1", "::1", "::ffff:127.0.0.1", "0:0:0:0:0:ffff:127.0.0.1", "127.5.5.5"]) expect(isLoopback(ip)).toBe(true);
  for (const ip of ["128.0.0.1", "::2", "::ffff:128.0.0.1"]) expect(isLoopback(ip)).toBe(false);
  expect(normalizeIp("::FFFF:1.2.3.4")).toBe("1.2.3.4");
  const ok = compileAllowlist(["10.1.2.0/24", "1.2.3.4"]);
  expect(ok("::ffff:10.1.2.9")).toBe(true);
  expect(ok("::ffff:1.2.3.4")).toBe(true);
  expect(ok("::ffff:10.1.3.9")).toBe(false);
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

test("periodicSpike needs repetition: a ramp up from idle or one lone spike is not a rhythm, three bursts are", () => {
  const step = [...Array(60).fill(0), ...Array(60).fill(40)]; // traffic simply starts
  const lone = Array(120).fill(2).map((x, i) => (i >= 50 && i < 55 ? 60 : x));
  const rhythm = Array.from({ length: 120 }, (_, i) => (i % 20 < 4 ? 60 : 2)); // a burst every 20 s
  expect(periodicSpike(step)).toBeNull();
  expect(periodicSpike(lone)).toBeNull();
  expect(periodicSpike(rhythm)?.lag).toBe(20);
});

test("compiled allowlist matches CIDRs above 128.0.0.0 too (a signed network used to never match)", async () => {
  const { compileAllowlist } = await import("../shield/src/rules.js");
  const m = compileAllowlist(["203.0.113.0/24", "10.0.0.0/8", "128.0.0.0/8"]);
  expect([m("203.0.113.9"), m("10.1.2.3"), m("128.1.1.1"), m("203.0.114.9"), m("11.0.0.1")]).toEqual([true, true, true, false, false]);
});
