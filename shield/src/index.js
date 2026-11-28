import { config } from "./config.js";
import { openDb, createRequestWriter } from "./db.js";
import { createLogger } from "./logger.js";
import { createMetrics } from "./metrics.js";
import { createDetector } from "./detector.js";
import { createMl } from "./ml.js";
import { createFirewall } from "./firewall.js";
import { createSites } from "./sites.js";
import { startProxy } from "./proxy.js";
import { startApi } from "./api.js";

const log = createLogger("shield");
const db = openDb();
db.run("UPDATE incidents SET ended_at = ? WHERE ended_at IS NULL", [Date.now()]); // left open by a previous crash or restart
const metrics = createMetrics();
const writer = createRequestWriter(db);
const fw = createFirewall({ enabled: config.nft, log });
const ml = createMl({ db, file: config.modelPath });
const detector = createDetector({
  ml, cfg: config.detector, metrics, db, allowlist: config.allowlist,
  onBlock: (ip, ttl) => { fw.block(ip, ttl); log("warn", "ip blocked", { ip, ttl }); },
  onUnblock: (ip) => fw.unblock(ip),
});
setInterval(() => detector.tick(), 1000);
// keep the SD card from filling: drop old request/feature rows hourly (blocks and incidents are kept)
const keepMs = config.retentionHours * 3600000;
const purge = () => {
  const old = Date.now() - keepMs;
  for (const t of ["requests", "features"]) db.run(`DELETE FROM ${t} WHERE id IN (SELECT id FROM ${t} WHERE ts < ? LIMIT 20000)`, [old]); // chunked: a huge delete would stall the event loop
  db.run("DELETE FROM blocks WHERE created_at < ?", [old]);
  db.run("DELETE FROM incidents WHERE started_at < ? AND ended_at IS NOT NULL", [old]);
};
purge();
setInterval(purge, 600000);
setInterval(() => fw.flush(), 1000);
const sites = createSites({ db, cfg: config, log });
const proxy = startProxy({ detector, metrics, writer, log, sites });
const api = startApi({ cfg: config, db, metrics, detector, proxy, sites, log, getMl: ml.info });

const shutdown = () => { ml.save(); writer.close(); proxy.stop(); api.stop(); process.exit(0); };
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown); // what systemd sends: without this the learned model and buffered rows are lost on every restart
