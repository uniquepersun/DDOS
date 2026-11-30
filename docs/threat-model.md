# Threat model

How each assumption in the problem statement is handled. **Built** = implemented and tested here. **Designed** = described in the reference architecture, not implemented. **Out of scope** = cannot be solved at this layer.

| Assumption / threat | Mitigation | Status |
|---|---|---|
| Hosted website must stay up | Two backends with health checks and failover; stale-cache serving; request coalescing and an in-flight cap protect backends; `Restart=always` systemd unit | Built |
| Single shield node is a single point of failure | Two shield nodes behind a floating IP or load balancer polling `/__shield/healthz` | Endpoint built, HA pair designed |
| Flood from one IP or range | `ip_rate`, `subnet_rate`, connection cap, escalating block time, optional nftables | Built |
| Many nodes with a shared profile (device, browser, geolocation) | Browser-fingerprint profile rule, timing-regularity rule, learned model | Built for device/browser. Geolocation is simulated (offline city hash), so there is no real country or ASN rule |
| Surge on one endpoint | Per-path baseline with bounded learning, surge rule | Built |
| Odd-hour and periodic spikes | Hourly baseline persisted in SQLite; short and 1-hour autocorrelation | Built |
| Slow or malformed requests | Header and body timeouts, strict parser, size limits | Built |
| Attacker sabotages the client-server link | Failover and stale-serve cover a failing backend link. TLS and mutual TLS between tiers would protect the link itself | Failover built, TLS designed |
| Attack from outside the cloud | All of the above | Built |
| Attack from inside the cloud | Backends should accept traffic only from the shield (firewall rule, see deploy notes); internal hosts that go through the shield are rate-limited like anyone else. Loopback is never blocked, since blocking it would cut off the proxy itself. `LIMIT_ONLY` lists trusted-but-not-immune hosts (internal services) that are throttled with 429 but never blocked | Built (backend lock-down is a deployment step) |
| A customer registers an origin that points at the internal network (SSRF) | Origins must resolve to public addresses; re-checked at every health poll; internal targets refused | Built |
| Spoofed source addresses | `X-Forwarded-For` ignored unless explicitly trusted, validated, trusted-proxy aware; the nftables set only receives real peers | Built |
| Poisoning the learning | Bounded baseline growth, clamped weights, capped label rates, no self-training on the model's own blocks | Built (reduces, does not remove, the risk) |
| Attacks on the dashboard | Control endpoints need a header that cross-site forms cannot send, plus a token when set; stream and query limits | Built |
| Volumetric L3/L4 floods that saturate the network link | Needs upstream scrubbing, CDN or ISP blackholing | Out of scope for a host-level tool |

## Limitations
- State is per node and in memory plus SQLite; two shield nodes do not share blocks.
- IPv4 only for subnet, nftables and allowlist logic.
- No TLS termination in the shield; terminate TLS in front of it.
- Geolocation on the globe is decorative.
- The ML labels are derived from the rules, so the model mostly generalises them.
- Evaluation so far is on traffic simulated on one machine, not on real internet traffic.
