// Optional kernel-level blocking (Linux, needs root + nft). Blocked IPs go into an nftables set with a
// timeout, so packets are dropped before they reach Bun. Enable with NFT=1. Everywhere else this is a no-op.
const IPV4 = /^(\d{1,3})(\.\d{1,3}){3}$/; // strict: the value is interpolated into an nft command

export function createFirewall({ enabled, run = (args) => Bun.spawnSync(["nft", ...args]), log = () => {}, platform = process.platform }) {
  if (!enabled || platform !== "linux") return { block() {}, unblock() {}, enabled: false };
  const setup = (args) => run(args.split(" "));
  setup("add table inet shield");
  setup("add set inet shield blocked { type ipv4_addr; flags timeout; }");
  setup("add chain inet shield input { type filter hook input priority -10; }");
  setup("add rule inet shield input ip saddr @blocked drop");
  const ok = (ip) => IPV4.test(ip);
  const exec = (verb, ip, extra = "") => {
    const r = run(`${verb} element inet shield blocked { ${ip}${extra} }`.split(" "));
    if (r?.exitCode) log("warn", "nft failed", { ip, verb });
  };
  return {
    enabled: true,
    block: (ip, ttlMs) => ok(ip) && exec("add", ip, ` timeout ${Math.ceil(ttlMs / 1000)}s`),
    unblock: (ip) => ok(ip) && exec("delete", ip),
  };
}
