// Dashboard client: one SSE stream drives everything; tables refresh from the JSON API every 2s.
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => Object.assign(document.createElement(tag), { textContent: text, className: cls ?? "" }); // textContent only: IPs/paths are attacker-controlled
const fmt = (n) => Math.round(n).toLocaleString();
// control actions: if the server wants a token (403), ask once and remember it for this tab
const call = async (method, u, body) => {
  const send = () => fetch(u, { method, body: body && JSON.stringify(body), headers: { "x-token": sessionStorage.getItem("tok") ?? "" } });
  let r = await send();
  if (r.status === 403 && (sessionStorage.setItem("tok", prompt("Dashboard token") ?? ""), true)) r = await send();
  return r;
};
const post = (u, body) => call("POST", u, body);
// the token (once entered) also unlocks the origin addresses in the site list
const get = (u) => fetch(u, { headers: { "x-token": sessionStorage.getItem("tok") ?? "" } }).then((r) => r.json());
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
  // one honest status, worst first: what an operator would want to know at a glance
  const up = s.upstreams.filter((u) => u.healthy).length, n = s.upstreams.length;
  const [label, cls, why] =
    s.budget?.paused ? ["PAUSED", "paused", `monthly traffic budget used up (${s.budget.usedGb.toFixed(1)} of ${s.budget.capGb} GB)`]
    : s.mode === "under_attack" ? ["UNDER ATTACK", "under_attack", "limits are tightened, offenders are being blocked"]
    : n && !up ? ["ORIGIN DOWN", "down", "no origin is answering: cached pages are served where possible"]
    : n === 0 ? ["NO SITE YET", "warn", "add a site below to start protecting it"]
    : up < n ? ["DEGRADED", "warn", `${n - up} of ${n} origins are not answering`]
    : s.activeBlocks ? ["BLOCKING", "warn", `${s.activeBlocks} address${s.activeBlocks === 1 ? " is" : "es are"} blocked right now`]
    : ["PROTECTED", "normal", "all origins healthy, no attack in progress"];
  const pill = $("modePill");
  pill.textContent = label;
  pill.className = "pill " + cls;
  $("incidentLine").textContent = s.incident
    ? `Incident #${s.incident.id}: ${s.incident.types.join(", ")} · ${s.incident.blockedIps} IPs blocked · peak ${s.incident.peakRps.toFixed(0)} rps`
    : `${why} · ${s.sites} site${s.sites === 1 ? "" : "s"} · ${s.rps.toFixed(1)} req/s`;
  document.title = `${label} · DDoS shield`;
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
  const [b, i, sites, trusted, pol] = await Promise.all([get("/api/blocks"), get("/api/incidents"), get("/api/sites"), get("/api/trusted"), get("/api/policy")]);
  renderRules(pol);
  $("trusted").replaceChildren(...(Array.isArray(trusted) ? trusted : []).map((t) => { const li = el("li", t + " ", "site"), btn = el("button", "remove", "btn small"); btn.onclick = () => call("DELETE", `/api/trusted?entry=${encodeURIComponent(t)}`).then(refresh); li.append(btn); return li; }));
  $("sites").replaceChildren(...(Array.isArray(sites) ? sites : []).map((x) => {
    const n = Array.isArray(x.origins) ? x.origins.length : x.origins, li = el("li", "", "site"), btn = el("button", "remove", "btn small"), box = el("span", "", "grow");
    box.append(el("b", `${x.healthy === n ? "●" : "○"} ${x.host}`), el("small", `${Array.isArray(x.origins) ? x.origins.map((o) => o.base).join(", ") + " · " : ""}${x.healthy}/${n} origins up · ${fmt(x.requests)} requests, ${fmt(x.blocked)} blocked`));
    btn.onclick = () => confirm(`Stop protecting ${x.host}? Point its DNS back at the origin first.`) && call("DELETE", `/api/sites?host=${encodeURIComponent(x.host)}`).then(refresh);
    li.append(box, btn);
    return li;
  }));
  if (!sites.length) $("sites").replaceChildren(el("li", "No site yet: add one below.", "msg"));
  $("blocks").replaceChildren(...b.active.map((x) => {
    const tr = el("tr"), btn = el("button", "unblock", "btn");
    btn.onclick = () => post("/api/unblock", { ip: x.ip }).then(refresh);
    tr.append(el("td", x.ip), el("td", x.geo ? `${x.geo.city}${x.geo.country ? ", " + x.geo.country : ""}${x.geo.real ? "" : " (demo)"}` : ""), el("td", x.rule === "manual" && x.detail ? `manual: ${x.detail}` : x.rule ?? ""), el("td", `${Math.max(0, Math.round((x.expiresAt - Date.now()) / 1000))}s`), el("td"));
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
// --- traffic log and clients: every request the shield handled, from the request log (kept RETENTION_HOURS) ---
let logRows = [], logBusy = false;
const filters = () => { const q = new URLSearchParams(); for (const [k, id] of [["ip", "fIp"], ["path", "fPath"], ["host", "fHost"], ["verdict", "fVerdict"]]) if ($(id).value.trim()) q.set(k, $(id).value.trim()); return q; };
const ipLink = (ip) => { const a = el("a", ip, "ipl"); a.onclick = () => { $("fIp").value = ip; loadLog(true); }; return a; };
async function loadLog(reset = false) {
  if (logBusy) return;
  logBusy = true;
  try {
    const q = filters(); q.set("limit", "200");
    if (!reset && logRows.length) q.set("before", logRows.at(-1).id);
    const r = await call("GET", "/api/requests?" + q);
    const rows = await r.json();
    if (!Array.isArray(rows)) return ($("logNote").textContent = "The traffic log needs the dashboard token.");
    logRows = reset ? rows : [...logRows, ...rows];
    $("log").replaceChildren(...logRows.map((x) => {
      const tr = el("tr", "", x.verdict === "allow" ? "" : "refused"), who = el("td");
      who.append(ipLink(x.ip));
      tr.append(el("td", new Date(x.ts).toLocaleTimeString()), who, el("td", `${x.method} ${x.host ?? ""}${x.path}`), el("td", x.status), el("td", x.verdict + (x.rule ? ": " + x.rule : "")), el("td", x.latency_ms?.toFixed(1)), el("td", x.ua ?? "", "ua"));
      return tr;
    }));
    $("logCount").textContent = `· ${logRows.length} shown`;
    $("logNote").textContent = rows.length < 200 ? "End of the log (older requests are purged after the retention period)." : "";
  } finally { logBusy = false; }
}
async function loadClients() {
  const r = await fetch("/api/clients", { headers: { "x-token": sessionStorage.getItem("tok") ?? "" } });
  if (!r.ok) return;
  $("clients").replaceChildren(...(await r.json()).map((c) => {
    const tr = el("tr", "", c.refused ? "refused" : ""), who = el("td"), act = el("td");
    who.append(ipLink(c.ip));
    if (c.trusted) act.append(el("span", "trusted", "legend"));
    else if (c.blocked) { const b = el("button", "unblock", "btn small"); b.onclick = () => post("/api/unblock", { ip: c.ip }).then(refresh); act.append(b); }
    else { const b = el("button", "block 1 h", "btn small"); b.onclick = () => confirm(`Block ${c.ip} for 1 hour?`) && post("/api/block", { ip: c.ip, minutes: 60, note: "from clients list" }).then(async (x) => { if (!x.ok) alert((await x.json()).error); refresh(); }); act.append(b); }
    tr.append(who, el("td", c.geo ? `${c.geo.city}${c.geo.country ? ", " + c.geo.country : ""}${c.geo.real ? "" : " (demo)"}` : ""), el("td", fmt(c.requests)), el("td", fmt(c.refused)), el("td", c.paths), el("td", new Date(c.last).toLocaleTimeString()), el("td", c.ua ?? "", "ua"), act);
    return tr;
  }));
}
$("logForm").onsubmit = (e) => { e.preventDefault(); loadLog(true); };
$("fClear").onclick = () => { for (const id of ["fIp", "fPath", "fHost", "fVerdict"]) $(id).value = ""; loadLog(true); };
$("logMore").onclick = () => loadLog(false);
// live: refresh the newest page every 3 s while the operator is looking at the top of it
setInterval(() => { if ($("fLive").checked && !document.hidden && $("log").parentElement.parentElement.scrollTop === 0 && logRows.length <= 200) loadLog(true); }, 3000);
setInterval(() => !document.hidden && loadClients(), 5000);
loadLog(true); loadClients();

// --- traffic rules ---
const rmsg = (text, cls = "") => { $("ruleMsg").textContent = text; $("ruleMsg").className = "msg " + cls; };
function renderRules(pol) {
  if (!pol || pol.error) return;
  const row = (kind, v) => { const li = el("li", v + " ", "site"), btn = el("button", "remove", "btn small"); btn.onclick = () => call("DELETE", `/api/policy?kind=${kind}&value=${encodeURIComponent(v)}`).then(refresh); li.append(btn); return li; };
  $("pathRules").replaceChildren(...(pol.paths.length ? pol.paths.map((v) => row("path", v)) : [el("li", "none", "msg")]));
  $("countryRules").replaceChildren(...(pol.countries.length ? pol.countries.map((v) => row("country", v)) : [el("li", "none", "msg")]));
  $("geoNote").textContent = pol.geoActive ? "" : "No real geolocation database is loaded on this shield (GEO_DB), so country rules are saved but not applied.";
}
for (const [form, input, kind] of [["pathForm", "pathEntry", "path"], ["countryForm", "countryEntry", "country"]]) {
  $(form).onsubmit = async (e) => {
    e.preventDefault();
    const r = await call("POST", "/api/policy", { kind, value: $(input).value.trim() });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) return rmsg(d.error ?? `failed (${r.status})`, "bad");
    rmsg(`Rule added: ${$(input).value.trim()}`, "ok"); $(input).value = ""; refresh();
  };
}

// --- manual controls ---
const cmsg = (text, cls = "") => { $("ctlMsg").textContent = text; $("ctlMsg").className = "msg " + cls; };
$("blockForm").onsubmit = async (e) => {
  e.preventDefault();
  const r = await call("POST", "/api/block", { ip: $("blockIp").value.trim(), minutes: Number($("blockFor").value), note: $("blockNote").value.trim() });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) return cmsg(`Not blocked: ${d.error ?? r.status}`, "bad");
  cmsg(`Blocked ${d.ip} until ${new Date(d.expiresAt).toLocaleString()}.`, "ok");
  $("blockIp").value = $("blockNote").value = "";
  refresh();
};
$("trustForm").onsubmit = async (e) => {
  e.preventDefault();
  const r = await call("POST", "/api/trusted", { entry: $("trustEntry").value.trim() });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) return cmsg(`Not trusted: ${d.error ?? r.status}`, "bad");
  cmsg(`${$("trustEntry").value.trim()} is trusted: it is never judged or blocked.`, "ok");
  $("trustEntry").value = "";
  refresh();
};

// --- add a site ---
const msg = (text, cls = "") => { $("siteMsg").textContent = text; $("siteMsg").className = "msg " + cls; };
$("useShieldHost").onclick = () => { if (info.publicHost) $("siteHost").value = info.publicHost; else msg("This shield does not know its public name: type your domain instead (or set PUBLIC_HOST).", "warn"); };
$("addSite").onsubmit = async (e) => {
  e.preventDefault();
  const host = $("siteHost").value.trim().replace(/^https?:\/\//, "").replace(/\/.*$/, ""), origin = $("siteOrigin").value.trim();
  msg("Checking the site…");
  const r = await call("POST", "/api/sites", { host, origins: [/^https?:\/\//.test(origin) ? origin : "https://" + origin] });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) return msg(`Could not add it: ${d.error ?? r.status}`, "bad");
  const own = info.publicHost && d.host === info.publicHost;
  const warn = d.originStatus === null ? "The shield could not reach the origin yet. " : d.originStatus === 401 || d.originStatus === 403 ? `The origin answered ${d.originStatus}: it is probably password- or login-protected (on Vercel, turn off Deployment Protection for production). ` : d.originStatus >= 500 ? `The origin answered ${d.originStatus}. ` : d.originRedirect && !d.originRedirect.startsWith("/") && new URL(d.originRedirect, "http://x").host !== new URL(d.origins[0]).host ? `The origin redirects to ${d.originRedirect}: use that address as the origin. ` : "";
  msg(`${warn}${own ? `Done. Open https://${d.host} to see your site through the shield.` : `Registered. Last step, at your DNS provider: CNAME ${d.host} → ${info.publicHost || "<the shield's address>"}${info.publicHost ? `, and run: fly certs add ${d.host} -a ${info.publicHost.replace(".fly.dev", "")}` : ""}.`}`, warn ? "warn" : "ok");
  $("siteHost").value = $("siteOrigin").value = "";
  refresh();
};
$("reset").onclick = () => post("/api/reset").then(refresh);

// --- stream ---
get("/api/info").then((i) => (info = i)).catch(() => {});
const es = new EventSource("/api/stream");
es.addEventListener("snapshot", (m) => { const d = JSON.parse(m.data); series = d.series; applyStats(d); d.recent.forEach(addFeed); draw(); });
es.addEventListener("stats", (m) => { const d = JSON.parse(m.data); applyStats(d); series = [...series.slice(d.series.length), ...d.series]; draw(); });
es.addEventListener("events", (m) => JSON.parse(m.data).forEach(addFeed));
refresh(); setInterval(refresh, 2000);
