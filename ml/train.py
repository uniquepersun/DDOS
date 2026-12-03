"""Offline retrain: reads labelled feature rows from the shield SQLite DB, fits logistic regression,
writes data/model.json (shield hot-reloads it) and records a row in model_versions.
Usage: uv run --project ml ml/train.py [db_path] [model_path]"""
import json, math, os, sqlite3, sys, time

db_path = sys.argv[1] if len(sys.argv) > 1 else "data/shield.db"
out_path = sys.argv[2] if len(sys.argv) > 2 else "data/model.json"
con = sqlite3.connect(db_path)
import random
all_rows = [(json.loads(v), l) for v, l in con.execute("SELECT vec, label FROM features")]
random.Random(42).shuffle(all_rows)  # fixed seed: reproducible split
cut = int(len(all_rows) * 0.8)
rows, held = all_rows[:cut], all_rows[cut:]  # fit on 80 %, report on the unseen 20 %
pos = sum(l for _, l in rows)
if pos < 5 or len(rows) - pos < 5:
    sys.exit(f"need >=5 samples of each class in the training split, have {pos} attack / {len(rows) - pos} normal")

sig = lambda z: 1 / (1 + math.exp(-max(-30, min(30, z))))
# Rule verdicts label mostly fast floods, so an unconstrained fit forgets slower repetitive bots. Pull the weights
# toward the shield's hand-set prior (same order as PRIOR in shield/src/ml.js) so data refines it instead of replacing it.
THRESHOLD = float(os.environ.get("ML_THRESHOLD", "0.8"))  # report precision/recall where the shield actually blocks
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

def evaluate(data):
    """Confusion-matrix metrics. NOTE: labels come from the shield's own rules and operator unblocks, so this measures how well the
    model reproduces/generalises those verdicts, not ground-truth attack detection."""
    pred = [(sig(w[0] + sum(a * b for a, b in zip(w[1:], v))) > THRESHOLD, bool(l)) for v, l in data]
    tp = sum(p and l for p, l in pred); fp = sum(p and not l for p, l in pred)
    fn = sum(l and not p for p, l in pred); tn = sum(not p and not l for p, l in pred)
    div = lambda a, b: a / b if b else None
    return {"n": len(data), "accuracy": div(tp + tn, len(data)), "precision": div(tp, tp + fp), "recall": div(tp, tp + fn), "false_positive_rate": div(fp, fp + tn)}

train_m, held_m = evaluate(rows), evaluate(held)
acc, recall = held_m["accuracy"], held_m["recall"]
ver = (con.execute("SELECT COALESCE(MAX(version),0) FROM model_versions").fetchone()[0]) + 1
con.execute("INSERT INTO model_versions (version, trained_at, source, metrics, weights) VALUES (?,?,?,?,?)",
            (ver, int(time.time() * 1000), "python", json.dumps({"train": train_m, "held_out": held_m, "labels": "rule-derived (circular), see docs"}), json.dumps(w)))
con.commit()
tmp = out_path + ".tmp"
with open(tmp, "w") as f:
    json.dump({"version": ver, "weights": w}, f)
os.replace(tmp, out_path)  # atomic: the shield never reads a half-written model
fmt = lambda x: "n/a" if x is None else f"{x:.3f}"
print(f"model v{ver}: train n={train_m['n']} | held-out n={held_m['n']} accuracy {fmt(held_m['accuracy'])} precision {fmt(held_m['precision'])} recall {fmt(held_m['recall'])} false-positive rate {fmt(held_m['false_positive_rate'])}")
