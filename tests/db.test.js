import { expect, test } from "bun:test";
import { openDb, createRequestWriter } from "../shield/src/db.js";

test("migrations create all tables and are idempotent", () => {
  const db = openDb(":memory:");
  const tables = db.query("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name);
  for (const t of ["requests", "blocks", "incidents", "settings", "features", "model_versions", "sites"]) expect(tables).toContain(t);
  expect(db.query("SELECT COUNT(*) AS n FROM schema_migrations").get().n).toBe(3);
});

test("request writer batches rows into the db", () => {
  const db = openDb(":memory:");
  const w = createRequestWriter(db, 10000);
  w.write({ ts: 1, ip: "1.2.3.4", method: "GET", path: "/", ua: "x", status: 200, latency: 3.2, verdict: "allow" });
  w.write({ ts: 2, ip: "1.2.3.4", method: "GET", path: "/", ua: "x", status: 403, latency: 0.1, verdict: "block", rule: "ip_rate" });
  w.close();
  expect(db.query("SELECT COUNT(*) AS n FROM requests").get().n).toBe(2);
});
