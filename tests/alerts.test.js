import { expect, test } from "bun:test";
import { createMetrics } from "../shield/src/metrics.js";
import { createAlerts } from "../shield/src/alerts.js";

const mk = (url) => {
  const sent = [];
  const metrics = createMetrics();
  const alerts = createAlerts({ cfg: { alertWebhookUrl: url, alertName: "Mumbai" }, metrics, log: () => {}, send: async (u, body) => { sent.push(body); return { ok: true }; } });
  return { sent, metrics, alerts };
};
const flush = () => new Promise((r) => setTimeout(r, 5));

test("attack start, end and anomalies are sent once; a repeated anomaly is muted; the message fits Slack and Discord", async () => {
  const { sent, metrics } = mk("https://hooks.example.com/x");
  metrics.emit({ kind: "incident_open", rule: "ip_rate" });
  metrics.emit({ kind: "alert", rule: "odd_hour_spike", detail: "300 req/s" });
  metrics.emit({ kind: "alert", rule: "odd_hour_spike", detail: "301 req/s" });
  metrics.emit({ kind: "incident_close", ttdMs: 2000, recoveryMs: 12000 });
  metrics.emit({ kind: "req" }); // ordinary traffic never alerts
  await flush();
  expect(sent.map((s) => s.event)).toEqual(["attack_started", "anomaly", "attack_ended"]);
  expect(sent[0].text).toBe(sent[0].content);
  expect(sent[0].text).toContain("[Mumbai]");
  expect(sent[2].text).toContain("recovered in 12s");
});

test("no URL: disabled and silent; at most ten messages a minute", async () => {
  const off = mk("");
  off.metrics.emit({ kind: "incident_open", rule: "x" });
  await flush();
  expect(off.alerts.enabled).toBe(false);
  expect(off.sent.length).toBe(0);
  const on = mk("https://hooks.example.com/x");
  for (let i = 0; i < 30; i++) on.metrics.emit({ kind: "incident_open", rule: "r" + i });
  await flush();
  expect(on.sent.length).toBe(10);
});
