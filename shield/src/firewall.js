// Optional kernel-level blocking (Linux, needs root + nft). Blocked IPs go into an nftables set with a
// timeout, so packets are dropped before they reach Bun. Enable with NFT=1. Everywhere else this is a no-op.
const IPV4 = /^(\d{1,3})(\.\d{1,3}){3}$/; // strict: the value is interpolated into an nft command

export function createFirewall({ enabled, run = (args) => Bun.spawnSync(["nft", ...args]), log = () => {}, platform = process.platform }) {
  if (!enabled || platform !== "linux") return { block() {}, unblock() {}, flush() {}, enabled: false };
  const setup = (args) => run(args.split(" "));
  setup("add table inet shield");
  setup("add set inet shield blocked { type ipv4_addr; flags timeout; }");
  setup("add chain inet shield input { type filter hook input priority -10; }");
  setup("flush chain inet shield input"); // idempotent across restarts: no duplicate drop rules
  setup("add rule inet shield input ip saddr @blocked drop");
  const ok = (ip) => IPV4.test(ip);
  // spawning nft is synchronous: queue changes and apply them as at most two commands per flush() (called once a second)
  const adds = new Map(), dels = new Set();
  const exec = (verb, list) => {
    const r = run(`${verb} element inet shield blocked { ${list} }`.split(" "));
    if (r?.exitCode) log("warn", "nft failed", { verb });
  };
  return {
    enabled: true,
    block(ip, ttlMs) { if (ok(ip)) { dels.delete(ip); adds.set(ip, Math.ceil(ttlMs / 1000)); } },
    unblock(ip) { if (ok(ip)) { adds.delete(ip); dels.add(ip); } },
    flush() {
      if (adds.size) exec("add", [...adds].map(([ip, s]) => `${ip} timeout ${s}s`).join(", "));
      if (dels.size) exec("delete", [...dels].join(", "));
      adds.clear();
      dels.clear();
    },
  };
}
