/**
 * Monthly egress budget. Fly bills outbound data and has no hard spending cap, so the shield counts the bytes it sends (kept in SQLite, per UTC month),
 * and at the cap it answers 503 to everything and stops its own Fly machine through the Machines API (a stopped machine bills almost nothing).
 * Restart it with `fly machine start` after raising the cap or when the month changes.
 */
export function createBudget({ db, cfg, log, now = Date.now, fetchFn = fetch }) {
  const capBytes = cfg.budgetEgressGb * 1e9;
  const month = () => new Date(now()).toISOString().slice(0, 7);
  const key = () => `egress_bytes_${month()}`;
  const get = db.query("SELECT value FROM settings WHERE key = ?");
  const put = db.query("INSERT INTO settings (key, value, updated_at) VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at");
  let m = month();
  let used = Number(get.get(key())?.value ?? 0);
  let paused = capBytes > 0 && used >= capBytes;
  let stopTried = 0;

  async function stopMachine() {
    stopTried = now();
    const { flyApiToken: tok, flyAppName: app, flyMachineId: id } = cfg;
    if (!tok || !app || !id) return log("warn", "budget reached; no Fly credentials to stop the machine, serving 503 only");
    const url = `https://api.machines.dev/v1/apps/${app}/machines/${id}/stop`;
    try {
      let r = await fetchFn(url, { method: "POST", headers: { authorization: `Bearer ${tok}` }, signal: AbortSignal.timeout(10000) });
      if (r.status === 401) r = await fetchFn(url, { method: "POST", headers: { authorization: tok }, signal: AbortSignal.timeout(10000) }); // macaroon tokens ("FlyV1 ...") are accepted bare
      log(r.ok ? "warn" : "error", r.ok ? "budget reached: machine stop requested" : "budget reached: machine stop failed", { status: r.status });
    } catch (e) { log("error", "budget reached: machine stop failed", { err: String(e?.name ?? e) }); }
  }

  function save() {
    if (!capBytes) return;
    if (month() !== m) { m = month(); used = 0; paused = false; stopTried = 0; } // a new month starts a new budget
    put.run(key(), String(Math.round(used)), now());
    if (paused && now() - stopTried > 60000) stopMachine(); // retried every minute until the machine is really down
  }
  const timer = capBytes ? setInterval(save, 5000) : null;
  if (paused) stopMachine();

  return {
    get paused() { return paused; },
    get usedGb() { return used / 1e9; },
    get capGb() { return cfg.budgetEgressGb; },
    /** Called with the size of every response sent to a visitor. */
    add(bytes) {
      if (!capBytes) return;
      used += bytes;
      if (!paused && used >= capBytes) { paused = true; log("warn", "monthly egress budget reached: pausing", { usedGb: used / 1e9 }); save(); }
    },
    save,
    stop: () => { if (timer) clearInterval(timer); save(); },
  };
}
