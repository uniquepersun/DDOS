"""Offline retrain: reads labelled feature rows from the shield SQLite DB, fits logistic regression,
writes data/model.json (shield hot-reloads it) and records a row in model_versions.
Usage: uv run --project ml ml/train.py [db_path] [model_path]"""
import json, math, sqlite3, sys, time

db_path = sys.argv[1] if len(sys.argv) > 1 else "data/shield.db"
out_path = sys.argv[2] if len(sys.argv) > 2 else "data/model.json"
con = sqlite3.connect(db_path)
rows = [(json.loads(v), l) for v, l in con.execute("SELECT vec, label FROM features")]
pos = sum(l for _, l in rows)
if pos < 5 or len(rows) - pos < 5:
    sys.exit(f"need >=5 samples of each class, have {pos} attack / {len(rows) - pos} normal")

sig = lambda z: 1 / (1 + math.exp(-max(-30, min(30, z))))
# Rule verdicts label mostly fast floods, so an unconstrained fit forgets slower repetitive bots. Pull the weights
# toward the shield's hand-set prior (same order as PRIOR in shield/src/ml.js) so data refines it instead of replacing it.
PRIOR = [-7.0, 6.0, 3.0, 2.0, 1.0]
LAMBDA = float(sys.argv[3]) if len(sys.argv) > 3 else 0.15
w = list(PRIOR)
# class-balanced weights: attacks are rare next to normal traffic
cw = {1: len(rows) / (2 * pos), 0: len(rows) / (2 * (len(rows) - pos))}
for _ in range(400):
    g = [0.0] * len(w)
    for v, l in rows:
        e = (sig(w[0] + sum(a * b for a, b in zip(w[1:], v))) - l) * cw[l]
        g[0] += e
        for i, x in enumerate(v):
            g[i + 1] += e * x
    w = [a - 0.5 * (b / len(rows) + LAMBDA * (a - p)) for a, b, p in zip(w, g, PRIOR)]

pred = [(sig(w[0] + sum(a * b for a, b in zip(w[1:], v))) > 0.5, l) for v, l in rows]
acc = sum(p == bool(l) for p, l in pred) / len(rows)
recall = sum(p for p, l in pred if l) / pos
ver = (con.execute("SELECT COALESCE(MAX(version),0) FROM model_versions").fetchone()[0]) + 1
con.execute("INSERT INTO model_versions (version, trained_at, source, metrics, weights) VALUES (?,?,?,?,?)",
            (ver, int(time.time() * 1000), "python", json.dumps({"accuracy": acc, "recall": recall, "n": len(rows)}), json.dumps(w)))
con.commit()
json.dump({"version": ver, "weights": w}, open(out_path, "w"))
print(f"model v{ver}: accuracy {acc:.3f}, attack recall {recall:.3f}, {len(rows)} samples")
