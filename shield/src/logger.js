import { appendFileSync, mkdirSync, renameSync, statSync, existsSync } from "node:fs";
import { join } from "node:path";
import { config } from "./config.js";

const MAX_BYTES = 5 * 1024 * 1024;
const KEEP = 3;

/** Structured JSON-lines logger with size-based rotation (shield.log -> shield.log.1 ...). */
export function createLogger(name = "shield", dir = config.logDir) {
  mkdirSync(dir, { recursive: true });
  const file = join(dir, `${name}.log`);
  const rotate = () => {
    for (let i = KEEP; i >= 1; i--) {
      const from = i === 1 ? file : `${file}.${i - 1}`;
      if (existsSync(from)) renameSync(from, `${file}.${i}`);
    }
  };
  return function log(level, msg, fields = {}) {
    const line = JSON.stringify({ t: new Date().toISOString(), level, msg, ...fields });
    try {
      if (existsSync(file) && statSync(file).size > MAX_BYTES) rotate();
      appendFileSync(file, line + "\n");
    } catch {}
    if (level !== "debug") console.log(`[${level}] ${msg}`, Object.keys(fields).length ? fields : "");
  };
}
