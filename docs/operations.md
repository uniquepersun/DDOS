# Operating the shield: dashboard controls and reports

Open the dashboard (`fly proxy 8000:8000 -a <app>`, then <http://localhost:8000>). Changes ask for the dashboard token once.

## Status
The pill at the top shows the worst current condition: **PAUSED** (monthly budget used up), **UNDER ATTACK**, **ORIGIN DOWN**, **NO SITE YET**, **DEGRADED** (some origins down), **BLOCKING** (an address is blocked now) or **PROTECTED**.

## Controls
| Control | What it does |
|---|---|
| Protected sites | add, check and remove sites ([guide](protect-your-site.md)) |
| Block an IP | refuse one address for 10 minutes to 7 days, with a note; survives a restart; never opens an incident or trains the model. Private and loopback addresses and trusted addresses are refused |
| Trusted addresses | never judged or blocked (an address or an IPv4 range of /16 or narrower); trusting an address unblocks it |
| Path rules | refuse a path prefix for everyone not trusted, e.g. `/wp-login.php`; case-insensitive, URL-decoded, duplicate slashes collapsed. Applied after detection, so a scanner that hammers it is still rate-limited |
| Country rules | refuse a country by two-letter code. **Needs a real geolocation database** (`GEO_DB`, see [geolocation](geolocation.md)); without one the rule is saved but not applied, and the dashboard says so |
| Unblock | on any active block; teaches the model that pattern was legitimate |

## Reports
`/report.html` (button "Full report" on the dashboard) shows, for every incident: when it started, was detected and ended, time to detect, recovery time, peak rate, the requests in its window (served versus blocked), and every address blocked with its location, rule, detail, how long it was held and its strikes. Plus a traffic chart with incident periods shaded, blocks by rule, **CSV** and **JSON** download, and print / save as PDF. API: `/api/report?hours=6` (1 to 168), `/api/report.csv`.

Retention: incidents and their blocks are kept `REPORT_RETENTION_DAYS` (30); per-request detail only `RETENTION_HOURS`, so an older incident shows its blocks but no request counts. The report is built at most every 30 seconds.

## Alerts and budget
[Alerts](protect-your-site.md#alerts) go to Slack or Discord; the [budget guard](hosting.md#cost-and-the-budget-guard-flyio) pauses the shield before Fly's bill passes the cap.
