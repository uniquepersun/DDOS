// Incident report page: one JSON document (/api/report) drives everything; all text goes through textContent (IPs and notes are attacker-controlled).
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => Object.assign(document.createElement(tag), { textContent: text ?? "", className: cls ?? "" });
const fmt = (n) => Math.round(n).toLocaleString();
const sec = (ms) => (ms == null ? "open" : ms < 1000 ? `${Math.round(ms)} ms` : ms < 120000 ? `${(ms / 1000).toFixed(1)} s` : `${(ms / 60000).toFixed(1)} min`);
const when = (t) => (t ? new Date(t).toLocaleString() : "…");
const tok = () => sessionStorage.getItem("tok") ?? "";
const hdr = { headers: { "x-token": tok() } };
const hours = Math.min(168, Math.max(1, Number(new URLSearchParams(location.search).get("hours")) || 6));

let d;
try {
  const r = await fetch(`/api/report?hours=${hours}`, hdr);
  if (r.status === 403) { sessionStorage.setItem("tok", prompt("Dashboard token") ?? ""); location.reload(); throw new Error("token needed"); }
  d = await r.json();
} catch (e) { $("meta").textContent = "Could not load the report: " + e.message; throw e; }

$("meta").textContent = `Generated ${when(d.generatedAt)}. Incidents and their blocks are kept ${d.retention.incidentDays} days; per-request detail ${d.retention.requestHours} hours, so older incidents show no request counts.`;
const t = d.totals;
for (const [v, label] of [[fmt(t.requestsLogged), "requests logged"], [fmt(t.blocked), "blocked or limited"], [t.incidents, "incidents"], [sec(t.avgDetectMs), "avg time to detect"], [sec(t.avgRecoveryMs), "avg recovery"], [sec(t.worstRecoveryMs), "worst recovery"], [fmt(t.peakRps), "peak req/s in an incident"]]) {
  const b = el("div"); b.append(el("b", v), el("span", label)); $("kpis").append(b);
}

// chart: bars per minute, incident windows shaded
const NS = "http://www.w3.org/2000/svg", mk = (tag, a) => { const n = document.createElementNS(NS, tag); for (const k in a) n.setAttribute(k, a[k]); return n; };
if (d.traffic.length) {
  const W = 1000, H = 220, t0 = d.traffic[0].t, t1 = d.traffic.at(-1).t + 60000, span = Math.max(t1 - t0, 60000), max = Math.max(...d.traffic.map((x) => x.n)), x = (ts) => ((ts - t0) / span) * W;
  const svg = mk("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "requests per minute, served and blocked, with incident periods shaded" });
  for (const i of d.incidents) { const a = Math.max(x(i.started_at), 0), b = Math.min(x(i.ended_at ?? d.generatedAt), W); if (b > 0 && a < W) svg.append(mk("rect", { x: a, y: 0, width: Math.max(b - a, 2), height: H, fill: "#ffb454", opacity: 0.18 })); }
  const bw = Math.max(W / (span / 60000) - 1, 1);
  for (const p of d.traffic) {
    const ho = ((p.n - p.blocked) / max) * H, hb = (p.blocked / max) * H;
    svg.append(mk("rect", { x: x(p.t), y: H - ho, width: bw, height: ho, fill: "#6fe3a0" }), mk("rect", { x: x(p.t), y: H - ho - hb, width: bw, height: hb, fill: "#ff6b6b" }));
  }
  $("chart").append(svg);
  $("chartNote").textContent = `Last ${hours} h · peak ${fmt(max)} requests/min · green served, red blocked, amber band = an incident. Change the window with ?hours=24.`;
} else $("chartNote").textContent = "No request data in this window.";

const rmax = Math.max(1, ...d.byRule.map((r) => r.n));
$("rules").replaceChildren(...(d.byRule.length ? d.byRule : [{ rule: "no blocks yet", n: 0 }]).map((r) => {
  const tr = el("tr"), bar = el("div"), td = el("td");
  bar.style.cssText = `background:var(--acc);height:10px;border-radius:5px;width:${(r.n / rmax) * 100}%`; td.style.width = "55%"; td.append(bar);
  tr.append(el("td", r.rule), el("td", r.n), td); return tr;
}));

$("incidents").replaceChildren(...(d.incidents.length ? d.incidents : []).map((i) => {
  const det = el("details"), sum = el("summary");
  sum.append(el("b", `#${i.id} · ${i.type.replaceAll("+", " + ")}`), el("span", ` · ${when(i.started_at)} · lasted ${sec(i.durationMs)}`, "mut"), i.open ? el("span", " · ONGOING", "open") : el("span"));
  const grid = el("table"); 
  for (const [k, v] of [["Time to detect", sec(i.ttd_ms)], ["Recovery time", sec(i.recovery_ms)], ["Started", when(i.started_at)], ["Detected", when(i.detected_at)], ["Ended", when(i.ended_at)], ["Peak rate", `${fmt(i.peak_rps ?? 0)} req/s`], ["Addresses blocked", i.blocked_ips], ["Requests in the window", i.requestsKept ? `${fmt(i.requests)} (${fmt(i.blockedRequests)} blocked or limited, ${i.requests ? Math.round((i.blockedRequests / i.requests) * 100) : 0}%)` : "not kept (older than the request log)"]]) {
    const tr = el("tr"); tr.append(el("th", k), el("td", String(v))); grid.append(tr);
  }
  const rules = el("p"); for (const [r, n] of Object.entries(i.blocksByRule)) rules.append(el("span", `${r} × ${n}`, "tag"));
  const bt = el("table"), head = el("tr");
  for (const h of ["When", "Address", "Where", "Rule", "Detail", "Held", "Strikes"]) head.append(el("th", h));
  bt.append(head);
  for (const b of i.blocks) {
    const tr = el("tr"), g = b.geo;
    tr.append(el("td", new Date(b.created_at).toLocaleTimeString()), el("td", b.ip), el("td", g ? `${g.city}${g.country ? ", " + g.country : ""}${g.real ? "" : " (demo)"}` : ""), el("td", b.rule), el("td", b.detail ?? ""), el("td", sec(b.ttl_ms)), el("td", b.strikes));
    bt.append(tr);
  }
  det.append(sum, grid, rules, i.blocks.length ? bt : el("p", "No blocks recorded for this window.", "mut"));
  if (i.blocks.length === 300) det.append(el("p", "Showing the first 300 blocks.", "mut"));
  return det;
}));
if (!d.incidents.length) $("incidents").append(el("p", "No incidents yet.", "mut"));

$("print").onclick = () => { document.querySelectorAll("details").forEach((x) => (x.open = true)); print(); };
$("json").onclick = () => { const a = el("a"); a.href = URL.createObjectURL(new Blob([JSON.stringify(d, null, 2)], { type: "application/json" })); a.download = "shield-report.json"; a.click(); };
$("csv").onclick = async (e) => { e.preventDefault(); const r = await fetch("/api/report.csv", hdr); const a = el("a"); a.href = URL.createObjectURL(await r.blob()); a.download = "incidents.csv"; a.click(); };
