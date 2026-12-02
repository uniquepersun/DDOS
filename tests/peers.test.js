import { expect, test } from "bun:test";
import { openDb } from "../shield/src/db.js";
import { createMetrics } from "../shield/src/metrics.js";
import { createDetector } from "../shield/src/detector.js";
import { createSites } from "../shield/src/sites.js";
import { createPeers } from "../shield/src/peers.js";
import { startProxy } from "../shield/src/proxy.js";
import { startApi } from "../shield/src/api.js";
import { createRequestWriter } from "../shield/src/db.js";
import { config } from "../shield/src/config.js";

function node(extra = {}) {
  const db = openDb(":memory:");
  const metrics = createMetrics();
  const cfg = { ...config, upstreams: [], allowPrivateOrigins: true, peers: [], detector: { ...config.detector, ipLimit: 10 }, ...extra };
  const detector = createDetector({ cfg: cfg.detector, metrics, db, protect: () => false });
  const sites = createSites({ db, cfg });
  const proxy = startProxy({ cfg: { ...cfg, proxyPort: 0 }, detector, metrics, writer: createRequestWriter(db), log: () => {}, sites });
  const peers = createPeers({ cfg, sites, detector, log: () => {} });
  const api = startApi({ cfg: { ...cfg, dashboardPort: 0 }, db, metrics, detector, proxy, sites, peers, log: () => {} });
  return { cfg, db, detector, sites, proxy, peers, api, url: `http://127.0.0.1:${api.port}`, stop() { api.stop(); proxy.stop(); sites.stop(); peers.stop(); } };
}
const flood = (d, ip) => { for (let i = 0; i < 12; i++) d.check({ ip, path: "/x", ua: "u" }); };

test("sites converge between nodes, removals included, last write wins", async () => {
  const a = node(), b = node();
  a.cfg.peers.push(b.url); b.cfg.peers.push(a.url);
  try {
    await a.sites.add("shop.example.com", ["http://127.0.0.1:9101"], 1000);
    await b.peers.pull();
    expect(b.sites.list().map((s) => s.host)).toEqual(["shop.example.com"]);
    a.sites.remove("shop.example.com", 2000);
    await b.peers.pull();
    expect(b.sites.list().length).toBe(0);
    await a.peers.pull(); // B's older state must not resurrect it
    expect(a.sites.list().length).toBe(0);
    await b.sites.add("shop.example.com", ["http://127.0.0.1:9102"], 3000); // newer re-add on B wins everywhere
    await a.peers.pull();
    expect(a.sites.list()[0].origins[0].base).toBe("http://127.0.0.1:9102");
  } finally { a.stop(); b.stop(); }
}, 15000);

test("a block on one node protects the other, and a manual unblock is not undone by the next sync", async () => {
  const a = node(), b = node();
  a.cfg.peers.push(b.url); b.cfg.peers.push(a.url);
  try {
    flood(a.detector, "203.0.113.7");
    expect(a.detector.isBlocked("203.0.113.7")).toBe(true);
    expect(b.detector.isBlocked("203.0.113.7")).toBe(false);
    await b.peers.pull();
    expect(b.detector.isBlocked("203.0.113.7")).toBe(true);
    expect(b.detector.check({ ip: "203.0.113.7", path: "/", ua: "u" }).action).toBe("block");
    a.detector.unblock("203.0.113.7", "manual");
    await a.peers.pull(); // A pulls B, which still holds the block: it must not come back
    expect(a.detector.isBlocked("203.0.113.7")).toBe(false);
    await b.peers.pull();
    expect(b.detector.isBlocked("203.0.113.7")).toBe(false);
  } finally { a.stop(); b.stop(); }
}, 15000);

test("a node ignores its own address among its peers, and a peer cannot push an internal origin", async () => {
  const a = node(), strict = node({ allowPrivateOrigins: false });
  a.cfg.peers.push(a.url, strict.url); strict.cfg.peers.push(a.url);
  try {
    await a.sites.add("internal.example.com", ["http://127.0.0.1:9"], 1000);
    await a.peers.pull(); // includes itself: skipped, no error loop
    expect(a.peers.state.peersSeen).toBe(1);
    await strict.peers.pull();
    expect(strict.sites.list().length).toBe(0); // rejected by the same origin validation as a local add
  } finally { a.stop(); strict.stop(); }
}, 15000);

test("the sync endpoint carries origins, so it needs the control check", async () => {
  const a = node({ dashboardToken: "tok" });
  try {
    expect((await fetch(`${a.url}/api/sync`)).status).toBe(403);
    expect((await fetch(`${a.url}/api/sync`, { headers: { "x-token": "bad" } })).status).toBe(403);
    expect((await fetch(`${a.url}/api/sync`, { headers: { "x-token": "tok" } })).status).toBe(200);
  } finally { a.stop(); }
});
