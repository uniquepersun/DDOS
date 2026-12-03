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

import { existsSync, writeFileSync } from "node:fs";

test("a half-written model file is retried on the next reload instead of being skipped for good", () => {
  const dir = mkdtempSync(join(tmpdir(), "reload-"));
  const file = join(dir, "model.json");
  const ml = createMl({ db: openDb(":memory:"), file });
  writeFileSync(file, '{"version": 5, "weights": [1, 2'); // partial write
  ml.reload();
  expect(ml.info().version).toBe(0);
  writeFileSync(file, JSON.stringify({ version: 5, weights: [-1, 2, 3, 4, 5] })); // same size class, completed shortly after
  ml.reload();
  expect(ml.info().version).toBe(5);
});

test("poisoning the online model with thousands of 'calm' labels of an evasive pattern does not blind it to an obvious burst", () => {
  const ml = createMl({ db: openDb(":memory:"), file: "/nonexistent" });
  const burst = [1.2, 0.95, 0.9, 0.6], spray = [0.9, 0.1, 0.05, 0.5]; // an obvious single-URL burst vs a unique-path sprayer
  expect(ml.score(burst)).toBeGreaterThan(0.8);
  for (let i = 0; i < 20000; i++) ml.learn("x", spray, 0, "calm");
  expect(ml.score(burst)).toBeGreaterThan(0.8); // without the pull toward the prior this fell to about 0.06
});
