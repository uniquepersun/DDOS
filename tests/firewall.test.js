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
  fw.block("5.6.7.8", 1000);
  fw.block("1.2.3.4; flush ruleset", 4500);
  fw.flush();
  expect(calls.at(-1)).toBe("add element inet shield blocked { 1.2.3.4 timeout 5s, 5.6.7.8 timeout 1s }");
  fw.unblock("1.2.3.4");
  fw.flush();
  expect(calls.at(-1)).toBe("delete element inet shield blocked { 1.2.3.4 }");
  const n = calls.length;
  fw.flush();
  expect(calls.length).toBe(n); // nothing queued, nothing spawned
  expect(calls.some((c) => c.includes("flush ruleset"))).toBe(false);
});
