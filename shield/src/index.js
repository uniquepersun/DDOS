import { config } from "./config.js";
import { openDb, createRequestWriter } from "./db.js";
import { createLogger } from "./logger.js";
import { createMetrics } from "./metrics.js";
import { createDetector } from "./detector.js";
import { createMl } from "./ml.js";
import { createFirewall } from "./firewall.js";
import { startProxy } from "./proxy.js";
import { startApi } from "./api.js";

const log = createLogger("shield");
const db = openDb();
db.run("UPDATE incidents SET ended_at = ? WHERE ended_at IS NULL", [Date.now()]); // left open by a previous crash or restart
const metrics = createMetrics();
const writer = createRequestWriter(db);
const fw = createFirewall({ enabled: process.env.NFT === "1", log });
const ml = createMl({ db, file: config.modelPath });
const detector = createDetector({
  ml, cfg: config.detector, metrics, db, allowlist: config.allowlist,
  onBlock: (ip, ttl) => { fw.block(ip, ttl); log("warn", "ip blocked", { ip, ttl }); },
  onUnblock: (ip) => fw.unblock(ip),
});
setInterval(() => detector.tick(), 1000);
// keep the SD card from filling: drop old request/feature rows hourly (blocks and incidents are kept)
const keepMs = config.retentionHours * 3600000;
const purge = () => { for (const t of ["requests", "features"]) db.run(`DELETE FROM ${t} WHERE ts < ?`, [Date.now() - keepMs]); };
purge();
setInterval(purge, 3600000);
const proxy = startProxy({ detector, metrics, writer, log });
const api = startApi({ cfg: config, db, metrics, detector, proxy, log, getMl: ml.info });

process.on("SIGINT", () => { ml.save(); writer.close(); proxy.stop(); api.stop(); process.exit(0); });
