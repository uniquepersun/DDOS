#!/usr/bin/env bun
// Downloads the free DB-IP "City Lite" database (IPv4) and builds the compact file the shield loads.
// Usage: bun scripts/geo-download.js [YYYY-MM] [out-dir]      then run the shield with GEO_DB=<out-dir>/geo.bin
// Data by DB-IP.com, licensed CC BY 4.0: keep the attribution (docs/geolocation.md).
import { mkdirSync, rmSync } from "node:fs";
import { buildGeo } from "../shield/src/geo.js";

const dir = process.argv[3] ?? "data/geo";
mkdirSync(dir, { recursive: true });
const now = new Date();
const month = (d) => `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}`;
const candidates = process.argv[2] ? [process.argv[2]] : [month(now), month(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1)))]; // the current month's file may not be published yet
let csv;
for (const m of candidates) {
  const url = `https://download.db-ip.com/free/dbip-city-lite-${m}.csv.gz`;
  const r = await fetch(url);
  if (!r.ok) { console.log(`${m}: not available (HTTP ${r.status})`); continue; }
  csv = `${dir}/dbip-city-lite-${m}.csv.gz`;
  console.log(`downloading ${url} ...`);
  await Bun.write(csv, r);
  break;
}
if (!csv) { console.error("no database could be downloaded"); process.exit(1); }
const n = await buildGeo(csv, `${dir}/geo.bin`);
rmSync(csv);
console.log(`built ${dir}/geo.bin with ${n} IPv4 ranges. Start the shield with GEO_DB=${dir}/geo.bin`);
