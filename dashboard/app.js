// Dashboard client: one SSE stream drives everything; tables refresh from the JSON API every 2s.
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => Object.assign(document.createElement(tag), { textContent: text, className: cls ?? "" }); // textContent only: IPs/paths are attacker-controlled
const fmt = (n) => Math.round(n).toLocaleString();
// control actions: if the server wants a token (403), ask once and remember it for this tab
const post = async (u, body) => {
  const send = () => fetch(u, { method: "POST", body: body && JSON.stringify(body), headers: { "x-token": sessionStorage.getItem("tok") ?? "" } });
  let r = await send();
  if (r.status === 403 && (sessionStorage.setItem("tok", prompt("Dashboard token") ?? ""), true)) r = await send();
  return r;
};
const get = (u) => fetch(u).then((r) => r.json());
let openInc = null, series = [], info = { server: { lat: 12.97, lng: 77.59, name: "Server" } };

$("ringText").textContent = "DDOS SHIELD · WATCHING THE WORLD ATTACK · ".repeat(2);

function applyStats(s) {
  $("heroCount").textContent = fmt(s.counters.blocked + s.counters.blockedConns);
  $("tRps").textContent = s.rps.toFixed(1);
  $("tServed").textContent = fmt(s.counters.served);
  $("tAttacks").textContent = fmt(s.uniqueAttacks);
  $("tFlagged").textContent = fmt(s.flaggedIps);
  $("tBlocks").textContent = fmt(s.activeBlocks);
  $("tLat").textContent = s.latency.avg.toFixed(1);
  $("tP95").textContent = s.latency.p95.toFixed(1);
  openInc = s.incident;
  $("ml").textContent = s.ml ? `ML model v${s.ml.version} · ${fmt(s.ml.samples)} samples learned` : "";
  const pill = $("modePill");
  pill.textContent = s.mode.replace("_", " ").toUpperCase();
  pill.className = "pill " + s.mode;
  $("incidentLine").textContent = s.incident
    ? `Incident #${s.incident.id}: ${s.incident.types.join(", ")} · ${s.incident.blockedIps} IPs blocked · peak ${s.incident.peakRps.toFixed(0)} rps`
    : "All quiet.";
  $("ups").replaceChildren(...s.upstreams.map((u) => el("li", `${u.healthy ? "●" : "○"} ${u.addr} ${u.healthy ? "healthy" : "down"}`)));
}

function addFeed(e) {
  const text = e.kind === "req" ? `${e.ip} ${e.method} ${e.path} → ${e.status} (${e.verdict}${e.rule ? ":" + e.rule : ""})`
    : `${e.kind}${e.ip ? " " + e.ip : ""}${e.rule ? " " + e.rule : ""}${e.detail ? " – " + e.detail : ""}${e.mode ? " " + e.mode : ""}`;
  const li = el("li", `${new Date(e.ts).toLocaleTimeString()} ${text}`, e.kind === "req" ? (e.verdict === "allow" ? "" : "block") : e.kind);
  $("feed").prepend(li);
  while ($("feed").children.length > 80) $("feed").lastChild.remove();
  if (e.kind === "block" && e.geo) arc(e.geo);
}

// --- chart ---
const cv = $("chart"), ctx = cv.getContext("2d");
function draw() {
  const w = (cv.width = cv.clientWidth * devicePixelRatio), h = (cv.height = 160 * devicePixelRatio);
  const css = getComputedStyle(document.body), max = Math.max(10, ...series.map((p) => p.total));
  const bar = w / Math.max(series.length, 1);
  series.forEach((p, i) => {
    const hs = (p.served / max) * h, hb = (p.blocked / max) * h;
    ctx.fillStyle = "#6fe3a0"; ctx.fillRect(i * bar, h - hs, bar - 1, hs);
    ctx.fillStyle = "#ff6b6b"; ctx.fillRect(i * bar, h - hs - hb, bar - 1, hb);
  });
  ctx.fillStyle = css.color; ctx.font = `${11 * devicePixelRatio}px system-ui`; ctx.fillText(max + " req/s", 4, 12 * devicePixelRatio);
}

// --- globe (globe.gl vendored; skipped gracefully if WebGL is missing) ---
let globe, arcs = [];
try {
  globe = Globe()($("globe")).globeImageUrl("vendor/earth-dark.jpg").backgroundColor("rgba(0,0,0,0)")
    .arcColor(() => ["#c288f7", "#ff6b6b"]).arcDashLength(0.4).arcDashGap(0.2).arcDashAnimateTime(1500).arcStroke(0.8).pointColor(() => "#c288f7").pointAltitude(0.02).pointRadius(0.6);
  globe.controls().autoRotate = true;
  globe.width($("globe").clientWidth).height(400);
} catch { $("globe").textContent = "Please use a browser with WebGL support."; }
function arc(g) {
  if (!globe) return;
  arcs = [...arcs.slice(-40), { startLat: g.lat, startLng: g.lng, endLat: info.server.lat, endLng: info.server.lng }];
  globe.arcsData(arcs).pointsData([...arcs, { startLat: info.server.lat, startLng: info.server.lng }].map((a) => ({ lat: a.startLat, lng: a.startLng })));
  globe.pointOfView({ lat: g.lat, lng: g.lng, altitude: 2.2 }, 1000);
}

// --- tables ---
async function refresh() {
  const [b, i, sites] = await Promise.all([get("/api/blocks"), get("/api/incidents"), get("/api/sites")]);
  $("sites").replaceChildren(...sites.map((x) => el("li", `${x.healthy === x.origins ? "●" : "○"} ${x.host} · ${x.healthy}/${x.origins} origins up · ${fmt(x.requests)} requests, ${fmt(x.blocked)} blocked`)));
  $("blocks").replaceChildren(...b.active.map((x) => {
    const tr = el("tr"), btn = el("button", "unblock", "btn");
    btn.onclick = () => post("/api/unblock", { ip: x.ip }).then(refresh);
    tr.append(el("td", x.ip), el("td", x.geo ? `${x.geo.city}${x.geo.country ? ", " + x.geo.country : ""}${x.geo.real ? "" : " (demo)"}` : ""), el("td", x.rule ?? ""), el("td", `${Math.max(0, Math.round((x.expiresAt - Date.now()) / 1000))}s`), el("td"));
    tr.lastChild.append(btn);
    return tr;
  }));
  $("incidents").replaceChildren(...i.map((x) => {
    const tr = el("tr");
    const s = (ms) => (ms == null ? "…" : (ms / 1000).toFixed(1) + "s");
    tr.append(el("td", x.id), el("td", x.type), el("td", fmt(x.ended_at == null && openInc?.id === x.id ? openInc.peakRps : x.peak_rps ?? 0)), el("td", s(x.ttd_ms)), el("td", s(x.recovery_ms)));
    return tr;
  }));
}
$("reset").onclick = () => post("/api/reset").then(refresh);

// --- stream ---
get("/api/info").then((i) => (info = i)).catch(() => {});
const es = new EventSource("/api/stream");
es.addEventListener("snapshot", (m) => { const d = JSON.parse(m.data); series = d.series; applyStats(d); d.recent.forEach(addFeed); draw(); });
es.addEventListener("stats", (m) => { const d = JSON.parse(m.data); applyStats(d); series = [...series.slice(d.series.length), ...d.series]; draw(); });
es.addEventListener("events", (m) => JSON.parse(m.data).forEach(addFeed));
refresh(); setInterval(refresh, 2000);
