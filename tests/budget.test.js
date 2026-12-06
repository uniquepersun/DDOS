import { expect, test } from "bun:test";
import { openDb } from "../shield/src/db.js";
import { createBudget } from "../shield/src/budget.js";

const cfg = { budgetEgressGb: 0.001, flyApiToken: "tok", flyAppName: "app", flyMachineId: "m1" }; // 1 MB cap
const mk = (db, clock, calls) => createBudget({ db, cfg, log: () => {}, now: () => clock.t, fetchFn: async (u, o) => { calls.push([u, o.headers.authorization]); return { ok: true, status: 200 }; } });

test("at the cap: pauses once, stops the machine, survives a restart, resets next month", async () => {
  const db = openDb(":memory:");
  const clock = { t: Date.UTC(2026, 11, 6) }, calls = [];
  const b = mk(db, clock, calls);
  b.add(600000);
  expect(b.paused).toBe(false);
  b.add(600000);
  expect(b.paused).toBe(true);
  await new Promise((r) => setTimeout(r, 5));
  expect(calls).toEqual([["https://api.machines.dev/v1/apps/app/machines/m1/stop", "Bearer tok"]]);
  b.stop();
  const again = mk(db, clock, []); // process restarted in the same month: still paused (usage was saved)
  expect(again.paused).toBe(true);
  again.stop();
  clock.t = Date.UTC(2027, 0, 1);
  const next = mk(db, clock, []);
  expect(next.paused).toBe(false); // new month, new budget
  next.stop();
});

test("cap 0 means off", () => {
  const b = createBudget({ db: openDb(":memory:"), cfg: { ...cfg, budgetEgressGb: 0 }, log: () => {} });
  b.add(1e12);
  expect(b.paused).toBe(false);
});
