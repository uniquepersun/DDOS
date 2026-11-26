import { config } from "./config.js";
import { openDb, createRequestWriter } from "./db.js";
import { createLogger } from "./logger.js";
import { createMetrics } from "./metrics.js";
import { createDetector } from "./detector.js";
import { createMl } from "./ml.js";
import { startProxy } from "./proxy.js";
import { startApi } from "./api.js";

const log = createLogger("shield");
const db = openDb();
const metrics = createMetrics();
const writer = createRequestWriter(db);
const ml = createMl({ db, file: config.modelPath });
const detector = createDetector({
  ml, cfg: config.detector, metrics, db, allowlist: config.allowlist,
  onBlock: (ip, ttl) => log("warn", "ip blocked", { ip, ttl }),
});
setInterval(() => detector.tick(), 1000);
const proxy = startProxy({ detector, metrics, writer, log });
const api = startApi({ cfg: config, db, metrics, detector, proxy, log, getMl: ml.info });

process.on("SIGINT", () => { ml.save(); writer.close(); proxy.stop(); api.stop(); process.exit(0); });
