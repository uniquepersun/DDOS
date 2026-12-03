import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { entropy } from "./rules.js";

// Online logistic-regression scorer. weights = [bias, rate, topShare, repetitiveness, burst].
// Starts from a hand-set prior, learns from rule verdicts as traffic flows, and hot-reloads
// model.json when the offline trainer (ml/train.py) writes a new one.
const PRIOR = [-7, 6, 3, 2, 1];
const PULL = 0.01; // strength of the pull toward PRIOR per learning step
const sigmoid = (z) => 1 / (1 + Math.exp(-z));

/** Turns one IP's window into a feature vector in roughly [0,1]. */
export function features(times, reqs, cfg) {
  const n = times.length;
  const counts = new Map();
  for (const p of reqs) counts.set(p, (counts.get(p) ?? 0) + 1);
  const top = n ? Math.max(...counts.values()) / n : 0;
  const rep = n > 1 ? 1 - Math.min(1, entropy(counts) / Math.log2(n)) : 0; // 1 = same URL over and over
  const span = n > 1 ? Math.max(times[n - 1] - times[0], 1) : cfg.windowMs;
  const burst = Math.min(1, cfg.windowMs / span / 4); // requests packed into a short span
  return [Math.min(2, n / cfg.ipLimit), top, rep, burst];
}

export function createMl({ db, file = "data/model.json", lr = 0.05, now = () => Date.now() }) {
  let w = [...PRIOR], version = 0, samples = 0, mtime = 0;
  const insert = db.query("INSERT INTO features (ts, ip, vec, label, source) VALUES (?,?,?,?,?)");

  const score = (v) => sigmoid(w[0] + v.reduce((s, x, i) => s + w[i + 1] * x, 0));
  return {
    score,
    /** One SGD step. Label 1 = confirmed attacker (rule fired), 0 = normal. Persists the sample for retraining. */
    learn(ip, v, label, source = "rule") {
      const err = label - score(v);
      const clamp = (x) => Math.max(-10, Math.min(10, x)); // one bad stretch of labels cannot run the weights away
      // each step also pulls every weight a little toward the hand-set prior, so a long run of one-sided labels cannot drag the model far away
      w[0] = clamp(w[0] + lr * err - PULL * (w[0] - PRIOR[0]));
      v.forEach((x, i) => (w[i + 1] = clamp(w[i + 1] + lr * err * x - PULL * (w[i + 1] - PRIOR[i + 1]))));
      samples++;
      insert.run(now(), ip, JSON.stringify(v), label, source);
    },
    /** Picks up a model written by the offline trainer. Cheap: one stat() per call. */
    reload() {
      if (!existsSync(file)) return;
      const m = statSync(file).mtimeMs;
      if (m === mtime) return;
      try {
        const j = JSON.parse(readFileSync(file, "utf8"));
        if (!(Array.isArray(j.weights) && j.weights.length === PRIOR.length && j.weights.every(Number.isFinite))) return;
        [w, version] = [j.weights, j.version ?? version + 1];
        mtime = m; // remembered only after a good load: a half-written file is retried on the next call instead of being skipped for good
      } catch {}
    },
    save: () => writeFileSync(file, JSON.stringify({ version, weights: w })),
    info: () => ({ version, samples, weights: w.map((x) => +x.toFixed(2)) }),
  };
}
