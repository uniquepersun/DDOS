import { Database } from "bun:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { config } from "./config.js";
import { migrations } from "./migrations.js";

export function openDb(path = config.dbPath) {
  if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true });
  const db = new Database(path, { create: true });
  db.exec("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;");
  db.exec("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER)");
  const done = new Set(db.query("SELECT version FROM schema_migrations").all().map((r) => r.version));
  for (const m of migrations) {
    if (done.has(m.version)) continue;
    db.transaction(() => {
      db.exec(m.sql);
      db.query("INSERT INTO schema_migrations VALUES (?, ?)").run(m.version, Date.now());
    })();
  }
  return db;
}

/** Buffers request rows and writes them in one transaction every `flushMs` so floods don't stall the proxy. */
export function createRequestWriter(db, flushMs = 500, maxBuffer = 20000) {
  const insert = db.query(
    "INSERT INTO requests (ts, ip, method, path, ua, status, latency_ms, verdict, rule, ml_score, host) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
  );
  const flushTx = db.transaction((rows) => {
    for (const r of rows) insert.run(r.ts, r.ip, r.method, r.path, r.ua, r.status, r.latency, r.verdict, r.rule ?? null, r.mlScore ?? null, r.host ?? null);
  });
  let buf = [];
  const flush = () => {
    if (!buf.length) return;
    const rows = buf;
    buf = [];
    try { flushTx(rows); } catch (e) { console.error("request log flush failed", String(e)); } // a full disk must not crash the shield
  };
  const timer = setInterval(flush, flushMs);
  return {
    write(row) {
      if (buf.length < maxBuffer) buf.push(row); // drop oldest-unwritten under extreme load rather than exhaust RAM
    },
    flush,
    close() {
      clearInterval(timer);
      flush();
    },
  };
}
