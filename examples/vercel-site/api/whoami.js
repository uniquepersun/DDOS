// Shows what reached the origin: through the shield, x-forwarded-host is the public name and x-shield-secret is present.
export default function handler(req, res) {
  const h = req.headers;
  res.setHeader("content-type", "application/json");
  res.end(JSON.stringify({ host_seen_by_origin: h.host, x_forwarded_host: h["x-forwarded-host"] ?? null, x_forwarded_for: h["x-forwarded-for"] ?? null, x_real_ip: h["x-real-ip"] ?? null, via_shield: !!h["x-shield-secret"] }, null, 2));
}
