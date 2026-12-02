// Versioned schema. Append new entries only; never edit an applied one.
export const migrations = [
  {
    version: 1,
    sql: `
CREATE TABLE requests (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, ip TEXT NOT NULL, method TEXT, path TEXT, ua TEXT,
  status INTEGER, latency_ms REAL, verdict TEXT NOT NULL, rule TEXT, ml_score REAL
);
CREATE INDEX idx_requests_ts ON requests(ts);
CREATE INDEX idx_requests_ip ON requests(ip);
CREATE TABLE blocks (
  id INTEGER PRIMARY KEY, ip TEXT NOT NULL, rule TEXT NOT NULL, detail TEXT,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, ttl_ms INTEGER NOT NULL,
  strikes INTEGER NOT NULL DEFAULT 1, released_at INTEGER
);
CREATE INDEX idx_blocks_ip ON blocks(ip);
CREATE TABLE incidents (
  id INTEGER PRIMARY KEY, type TEXT NOT NULL, started_at INTEGER NOT NULL, detected_at INTEGER,
  ended_at INTEGER, ttd_ms INTEGER, recovery_ms INTEGER, peak_rps REAL, blocked_ips INTEGER DEFAULT 0
);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL);
`,
  },
  {
    version: 2,
    sql: `
CREATE TABLE features (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, ip TEXT NOT NULL, vec TEXT NOT NULL,
  label INTEGER NOT NULL, source TEXT NOT NULL
);
CREATE TABLE model_versions (
  id INTEGER PRIMARY KEY, version INTEGER NOT NULL, trained_at INTEGER NOT NULL,
  source TEXT NOT NULL, metrics TEXT, weights TEXT NOT NULL
);
`,
  },
  {
    version: 3,
    sql: `
CREATE TABLE sites (
  host TEXT PRIMARY KEY, origins TEXT NOT NULL, created_at INTEGER NOT NULL
);
ALTER TABLE requests ADD COLUMN host TEXT;
`,
  },
  {
    version: 4,
    sql: `
ALTER TABLE sites ADD COLUMN updated_at INTEGER;
ALTER TABLE sites ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0;
UPDATE sites SET updated_at = created_at;
`,
  },
];
