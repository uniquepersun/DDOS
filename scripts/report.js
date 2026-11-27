// Builds docs/report.html (self-contained) from the shield's SQLite data: detection and recovery numbers for the write-up.
// Usage: bun scripts/report.js [db_path] [out_path]
import { Database } from "bun:sqlite";
import { writeFileSync } from "node:fs";

const [dbPath = "data/shield.db", out = "docs/report.html"] = process.argv.slice(2);
const db = new Database(dbPath, { readonly: true });
const all = (sql) => db.query(sql).all();
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
const sec = (ms) => (ms == null ? "open" : (ms / 1000).toFixed(1) + " s");

const incidents = all("SELECT * FROM incidents ORDER BY id");
const closed = incidents.filter((i) => i.recovery_ms != null && i.recovery_ms < 3600000);
const avg = (a) => (a.length ? a.reduce((x, y) => x + y, 0) / a.length : 0);
const byRule = all("SELECT rule, COUNT(*) n FROM blocks GROUP BY rule ORDER BY n DESC");
const totals = all("SELECT COUNT(*) n, SUM(verdict IN ('block','limit')) blocked FROM requests")[0];
const models = all("SELECT version, trained_at, metrics FROM model_versions ORDER BY version");
const series = all("SELECT ts/1000 AS t, SUM(verdict='allow') ok, SUM(verdict!='allow') bad FROM requests GROUP BY t ORDER BY t");

function chart() {
  if (!series.length) return "<p>No request data.</p>";
  const W = 900, H = 200, max = Math.max(...series.map((s) => s.ok + s.bad)), t0 = series[0].t, span = series.at(-1).t - t0 || 1;
  const bars = series.map((s) => {
    const x = ((s.t - t0) / span) * W, ho = (s.ok / max) * H, hb = (s.bad / max) * H;
    return `<rect x="${x.toFixed(1)}" y="${H - ho}" width="2" height="${ho}" fill="#6fe3a0"/><rect x="${x.toFixed(1)}" y="${H - ho - hb}" width="2" height="${hb}" fill="#ff6b6b"/>`;
  });
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="requests per second, served vs blocked">${bars.join("")}</svg><p class="mut">peak ${max} req/s · green served · red blocked</p>`;
}
const ruleMax = Math.max(1, ...byRule.map((r) => r.n));
const html = `<!doctype html><meta charset="utf-8"><title>Shield report</title>
<style>body{background:#000;color:#f7f7f7;font:15px system-ui;margin:2rem auto;max-width:960px;padding:0 1rem}h1{color:#c288f7}
.k{display:flex;gap:1rem;flex-wrap:wrap}.k div{background:#111;border:1px solid #262626;border-radius:14px;padding:1rem 1.4rem}.k b{display:block;font-size:1.8rem}
table{width:100%;border-collapse:collapse}td,th{padding:6px;border-bottom:1px solid #262626;text-align:left}.mut{color:#8a8a8a}.bar{background:#c288f7;height:10px;border-radius:5px}</style>
<h1>DDoS shield: detection and recovery report</h1>
<div class="k"><div><b>${totals.n.toLocaleString()}</b>requests logged</div><div><b>${(totals.blocked ?? 0).toLocaleString()}</b>blocked or limited</div>
<div><b>${incidents.length}</b>incidents</div><div><b>${sec(avg(incidents.filter((i) => i.ttd_ms != null).map((i) => i.ttd_ms)))}</b>avg time to detect</div>
<div><b>${sec(avg(closed.map((i) => i.recovery_ms)))}</b>avg recovery</div></div>
<h2>Traffic</h2>${chart()}
<h2>Blocks by rule</h2><table>${byRule.map((r) => `<tr><td>${esc(r.rule)}</td><td>${r.n}</td><td style="width:50%"><div class="bar" style="width:${(r.n / ruleMax) * 100}%"></div></td></tr>`).join("")}</table>
<h2>Incidents</h2><table><tr><th>#</th><th>Rules</th><th>Detect</th><th>Recovery</th><th>Peak rps</th><th>IPs blocked</th></tr>
${incidents.map((i) => `<tr><td>${i.id}</td><td>${esc(i.type)}</td><td>${sec(i.ttd_ms)}</td><td>${sec(i.recovery_ms)}</td><td>${Math.round(i.peak_rps ?? 0)}</td><td>${i.blocked_ips}</td></tr>`).join("")}</table>
<h2>Model versions</h2><table>${models.map((m) => `<tr><td>v${m.version}</td><td>${new Date(m.trained_at).toLocaleString()}</td><td>${esc(m.metrics)}</td></tr>`).join("") || "<tr><td>none trained yet</td></tr>"}</table>`;
writeFileSync(out, html);
console.log(`wrote ${out}: ${incidents.length} incidents, ${totals.n} requests`);
