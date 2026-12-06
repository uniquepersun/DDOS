/** Sends attack alerts to a chat/webhook URL (Slack, Discord or any JSON endpoint). The URL is a secret: only its host is ever logged. */
export function createAlerts({ cfg, metrics, log, send = (url, body) => fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), redirect: "manual", signal: AbortSignal.timeout(5000) }) }) {
  const url = cfg.alertWebhookUrl;
  const name = cfg.alertName;
  const lastByRule = new Map();
  let sentThisMinute = [];
  const secs = (ms) => `${Math.round(ms / 1000)}s`;

  async function notify(event, text, extra = {}) {
    if (!url) return false;
    const t = Date.now();
    sentThisMinute = sentThisMinute.filter((x) => t - x < 60000);
    if (sentThisMinute.length >= 10) return false; // a flapping detector must not spam a channel (or get the webhook disabled)
    sentThisMinute.push(t);
    const msg = `[${name}] ${text}`;
    try {
      // "text" is Slack's field, "content" Discord's; a generic receiver gets the structured event as well
      const res = await send(url, { text: msg, content: msg, event, shield: name, at: new Date(t).toISOString(), ...extra });
      if (!res.ok) log("warn", "alert webhook refused", { status: res.status, host: new URL(url).host });
      return res.ok;
    } catch (e) {
      log("warn", "alert webhook failed", { err: String(e?.name ?? e), host: new URL(url).host });
      return false;
    }
  }

  if (url) {
    try { new URL(url); } catch { log("warn", "ALERT_WEBHOOK_URL is not a valid URL: alerts disabled"); }
    metrics.subscribe((e) => {
      if (e.kind === "incident_open") notify("attack_started", `Attack detected (${e.rule}). The shield is blocking and limiting offenders.`, { rule: e.rule });
      else if (e.kind === "incident_close") notify("attack_ended", `Attack over: detected after ${secs(e.ttdMs)}, recovered in ${secs(e.recoveryMs)}.`, { ttdMs: e.ttdMs, recoveryMs: e.recoveryMs });
      else if (e.kind === "alert" && t(e.rule)) notify("anomaly", `Anomaly: ${e.rule}. ${e.detail}`, { rule: e.rule });
    });
  }
  function t(rule) { // at most one anomaly message per rule per 5 minutes
    const now = Date.now();
    if (now - (lastByRule.get(rule) ?? 0) < 300000) return false;
    lastByRule.set(rule, now);
    return true;
  }

  return { enabled: !!url, test: () => notify("test", "Test alert: the webhook works.") };
}
