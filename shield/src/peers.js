import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { randomUUID } from "node:crypto";

/**
 * Keeps two or more shield nodes in step: every few seconds each node pulls its peers' site list, active blocks and operator releases
 * and merges them (sites: last write wins; blocks: adopted until they expire). A peer entry may be a hostname that resolves to several
 * addresses (Fly's <app>.internal does), in which case every address is asked and the node skips itself by id.
 * shortcut: per-client request windows are not shared, so an attacker split across nodes is counted per node; upgrade to a shared store if that matters.
 */
export function createPeers({ cfg, sites, detector, log }) {
  const id = randomUUID();
  const state = { id, lastSync: 0, peersSeen: 0, errors: 0 };
  async function endpoints() {
    const out = [];
    for (const raw of cfg.peers) {
      const u = new URL(raw);
      const addrs = isIP(u.hostname.replace(/^\[|\]$/g, "")) ? [u.hostname] : (await lookup(u.hostname, { all: true }).catch(() => [])).map((a) => (a.family === 6 ? `[${a.address}]` : a.address));
      for (const a of addrs) out.push(`${u.protocol}//${a}${u.port ? ":" + u.port : ""}`);
    }
    return out;
  }
  async function pull() {
    let seen = 0;
    for (const base of await endpoints()) {
      try {
        const r = await fetch(`${base}/api/sync`, { headers: { "x-token": cfg.dashboardToken }, signal: AbortSignal.timeout(2000) });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const body = await r.json();
        if (body.node === id) continue; // that address is us
        seen++;
        await sites.merge(body.sites ?? []);
        detector.importState(body);
      } catch (e) { state.errors++; log("debug", "peer sync failed", { peer: base, err: String(e.message ?? e) }); }
    }
    state.peersSeen = seen;
    state.lastSync = Date.now();
  }
  const timer = cfg.peers.length ? setInterval(pull, cfg.peerSyncMs) : null;
  return { state, pull, stop: () => timer && clearInterval(timer), payload: () => ({ node: id, sites: sites.snapshot(), ...detector.exportState() }) };
}
