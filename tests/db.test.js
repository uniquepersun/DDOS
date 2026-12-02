import { expect, test } from "bun:test";
import { openDb, createRequestWriter } from "../shield/src/db.js";

test("migrations create all tables and are idempotent", () => {
  const db = openDb(":memory:");
  const tables = db.query("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name);
  for (const t of ["requests", "blocks", "incidents", "settings", "features", "model_versions", "sites"]) expect(tables).toContain(t);
  expect(db.query("SELECT COUNT(*) AS n FROM schema_migrations").get().n).toBe(4);
});

test("request writer batches rows into the db", () => {
  const db = openDb(":memory:");
  const w = createRequestWriter(db, 10000);
  w.write({ ts: 1, ip: "1.2.3.4", method: "GET", path: "/", ua: "x", status: 200, latency: 3.2, verdict: "allow" });
  w.write({ ts: 2, ip: "1.2.3.4", method: "GET", path: "/", ua: "x", status: 403, latency: 0.1, verdict: "block", rule: "ip_rate" });
  w.close();
  expect(db.query("SELECT COUNT(*) AS n FROM requests").get().n).toBe(2);
});

import { buildGeo, loadGeo, locate, unloadGeo } from "../shield/src/geo.js";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("geolocation: build a binary from CSV, load it, look addresses up, fall back for unknown ones", async () => {
  const dir = mkdtempSync(join(tmpdir(), "geo-"));
  writeFileSync(join(dir, "t.csv"), [
    "0.0.0.0,0.255.255.255,ZZ,ZZ,,,0,0",
    '1.0.0.0,1.0.0.255,OC,AU,Queensland,"South Brisbane",-27.4767,153.017',
    '1.0.1.0,1.0.1.255,OC,AU,Queensland,"South Brisbane",-27.4767,153.017', // adjacent, same city: merged into one range
    '8.8.8.0,8.8.8.255,NA,US,California,"Mountain View, CA",37.422,-122.085', // comma and quotes inside a field
    "2001:db8::,2001:db8::ffff,EU,DE,,Berlin,52.5,13.4", // IPv6 section: ignored
  ].join("\n"));
  try {
    expect(await buildGeo(join(dir, "t.csv"), join(dir, "g.bin"))).toBe(3); // ZZ row, merged AU range, US row
    unloadGeo();
    expect(locate("1.0.0.7").real).toBe(false); // nothing loaded yet
    expect(await loadGeo(join(dir, "missing.bin"))).toBe(0);
    expect(await loadGeo(join(dir, "g.bin"))).toBe(3);
    expect(locate("1.0.1.200")).toMatchObject({ city: "South Brisbane", country: "AU", real: true });
    expect(locate("8.8.8.8")).toMatchObject({ city: "Mountain View, CA", country: "US", real: true });
    for (const ip of ["9.9.9.9", "10.0.0.1", "0.1.2.3", "2001:db8::1", "not an ip"]) expect(locate(ip).real).toBe(false); // gaps, ZZ ranges, IPv6, junk
    expect(await loadGeo(join(dir, "t.csv"))).toBe(3); // plain CSV also loads
  } finally { unloadGeo(); }
});
