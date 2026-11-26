import { expect, test } from "bun:test";
import { createFirewall } from "../shield/src/firewall.js";

test("firewall is a no-op unless enabled on linux", () => {
  const calls = [];
  const fw = createFirewall({ enabled: true, platform: "darwin", run: (a) => calls.push(a) });
  fw.block("1.2.3.4", 5000);
  expect(calls).toEqual([]);
});

test("firewall adds timed set elements and rejects non-IPv4 input", () => {
  const calls = [];
  const fw = createFirewall({ enabled: true, platform: "linux", run: (a) => calls.push(a.join(" ")) });
  fw.block("1.2.3.4", 4500);
  fw.block("1.2.3.4; flush ruleset", 4500);
  fw.unblock("1.2.3.4");
  expect(calls.slice(-2)).toEqual(["add element inet shield blocked { 1.2.3.4 timeout 5s }", "delete element inet shield blocked { 1.2.3.4 }"]);
  expect(calls.some((c) => c.includes("flush"))).toBe(false);
});
