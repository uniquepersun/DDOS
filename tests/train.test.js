import { expect, test } from "bun:test";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDb } from "../shield/src/db.js";
import { createMl } from "../shield/src/ml.js";

const hasPython = Bun.spawnSync(["python3", "--version"]).exitCode === 0;

test.skipIf(!hasPython)("offline trainer produces a model the shield can load, and refuses too little data", () => {
  const dir = mkdtempSync(join(tmpdir(), "train-"));
  const dbPath = join(dir, "t.db"), modelPath = join(dir, "model.json");
  const db = openDb(dbPath);
  const run = () => Bun.spawnSync(["python3", "ml/train.py", dbPath, modelPath]);
  expect(run().exitCode).not.toBe(0); // no samples yet
  const ins = db.query("INSERT INTO features (ts, ip, vec, label, source) VALUES (1, 'x', ?, ?, 't')");
  for (let i = 0; i < 40; i++) {
    ins.run(JSON.stringify([1 + (i % 5) / 10, 0.95, 0.9, 0.6]), 1);
    ins.run(JSON.stringify([0.1 + (i % 5) / 50, 0.4, 0.2, 0.1]), 0);
  }
  const r = run();
  expect(r.exitCode).toBe(0);
  const model = JSON.parse(readFileSync(modelPath, "utf8"));
  expect(model.weights.length).toBe(5);
  const ml = createMl({ db, file: modelPath });
  ml.reload();
  expect(ml.info().version).toBe(1);
  expect(ml.score([1.2, 0.95, 0.9, 0.6])).toBeGreaterThan(0.8);
  expect(ml.score([0.1, 0.4, 0.2, 0.1])).toBeLessThan(0.2);
});
