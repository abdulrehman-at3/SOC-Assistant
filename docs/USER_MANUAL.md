# SOCAssist — User Manual

## 1. Signing in

Open `http://127.0.0.1:5000` and sign in with your SOC account. Sessions end after 30 minutes of inactivity and after five wrong
passwords the account/IP is locked for ten minutes. Use the **•••** button in the sidebar to change your password (10+ characters,
with upper-case, lower-case, a digit and a symbol) and the moon icon to switch between dark and light themes.

![Login](screenshots/01-login.png)

## 2. Dashboard

![Dashboard](screenshots/02-dashboard.png)

* **Cards** — open alerts, critical alerts, investigating, closed in the last 24 hours. Click a card to open the matching list.
* **Charts** — alerts by severity, analyst verdicts (True/False Positive, Benign, Needs Investigation), 7-day trend, categories,
  log sources, most affected hosts, average investigation time, open vs closed cases.
* **Most recent alerts** — click any row to open the alert.

## 3. Working the alert queue

![Alert queue](screenshots/03-alert-queue.png)

* **Search** matches alert id, title, description, host, user, IPs, process, command line, rule, category and source.
  Try `WIN-PC-07`, `employee01`, `10.10.10.45`, `PowerShell`.
* **Filters** — severity, status, analyst, host, user and (under **More filters**) alert type, IP, verdict, category, log source and dates.
  Filters are kept in the address bar, so a filtered view can be bookmarked or shared.
* Click a column heading to sort. **Investigate** opens (or resumes) the case for that alert; **Open case** appears once it exists.
* On an alert page without a case you can mark it *Assigned* or assign it to yourself.

## 4. The investigation workspace

Clicking **Investigate** creates a case such as `INV-2026-000127`, makes you its owner and opens the workspace. The header shows the
case id, severity, status, owner, host/user/IP chips and the status path
`NEW → ASSIGNED → INVESTIGATING → PENDING → ESCALATED → RESOLVED → CLOSED`.

![Workspace overview](screenshots/05-workspace-overview.png)

| Tab | What you get |
|---|---|
| **Overview** | Alert summary · **risk indicators** (HIGH → LOW, each with its rule id R1…R13 and source) · *mitigating context* · **investigation priority** (heuristic — expand "How the score was built") · correlation rules triggered · your decision so far |
| **Entities** | User, host and IP profiles (department, status, last login, failed logons, hosts used, running processes, security status, alerts, threat intelligence). Everything links to full entity pages |
| **Process** | Process information, **command-line analysis** (flagged patterns, decoded `-EncodedCommand`, URLs) and the **process tree** with the alert process highlighted |
| **Authentication** | Logons in the window with the "failures → success → suspicious process" pattern called out |
| **Network** | Connections with external destinations, domains and reputation badges |
| **Related** | Other alerts sharing the host, user or IP (with the match reason and time offset) |
| **Timeline** | Chronological story; filter by type; change the window (before/after minutes) |
| **Evidence** | The evidence panel, your own evidence, and the evidence graph |
| **MITRE** | Techniques, tactics and the evidence each mapping is based on |
| **Analyst work** | Status, verdict, recommended actions, findings, notes |
| **Report** | Preview, print, and export PDF / JSON / CSV |

![Process tree](screenshots/07-process-tree.png)
![Timeline](screenshots/11-timeline.png)

> **Indicators, not verdicts.** The platform never says "malicious". Threat-intelligence results are labelled *supporting evidence*
> and are capped in the score. You decide.

### Selecting evidence

On **Evidence**, tick the indicators that support your conclusion and press **Add selected evidence** — they become part of the
case record (with source, time and severity). Use **Add your own evidence** for things the telemetry cannot show ("user confirmed
they did not run PowerShell"). Added items can be removed by the case owner.

![Evidence](screenshots/12-evidence.png)

### Recording your decision (Analyst work)

1. **Findings** — your formal conclusion (needed to resolve/close; at least 20 characters).
2. **Final verdict** — click exactly one of *True Positive*, *False Positive*, *Benign*, *Needs Investigation* and press **Set verdict**.
   You can change it later; every change is audited.
3. **Recommended action** — tick any of the 12 actions and add free text.
4. **Notes** — add as many as you like; edit your own (the earlier text is kept and shown via "edited n×").
5. **Case status** — buttons show only the transitions that are allowed. *Resolve* requires a final verdict (not *Needs Investigation*)
   and findings; *Close* makes the case read-only until an admin reopens it.

![Analyst work](screenshots/14-analyst-work.png)

Only the case owner and admins can change a case; other analysts see it read-only (with a banner saying who owns it).

## 5. Entity pages and search

Click any host, user or IP chip. **IP pages** classify the address (Private/Public, Internal/External) and show reputation for
external addresses; **user pages** show activity and risk indicators; **host pages** show running processes and connections.
The top search box (shortcut **/**) searches alerts, cases, hosts, users and IPs at once.

## 6. Reports

On a case's **Report** tab (or **Reports** in the menu) export:

* **PDF** — professional layout following the spec: case, alert summary, risk indicators, evidence, timeline, related events,
  threat intelligence, MITRE mapping, findings, notes, recommended action, verdict, analyst and date;
* **JSON** — the full structured report;
* **CSV** — one row per item, safe to open in Excel (formula characters are neutralised).

## 7. Administrator guide

| Page | Use it to |
|---|---|
| **Analysts** | add analysts/admins, edit names/roles, reset passwords, deactivate accounts (you cannot deactivate yourself or the last admin) |
| **Severity rules** | raise severity automatically at ingestion, e.g. `command_line` *regex* `(?i)mimikatz` → CRITICAL (rules never lower severity) |
| **Threat intel** | enable/disable sources; for AbuseIPDB export `ABUSEIPDB_API_KEY` and enter only that *name*. The app works fully without any source |
| **Statistics** | workload per analyst, verdict distribution, case statuses, average investigation time |
| **Audit log** | every login, change, export and admin action — filter by actor, action prefix, text and dates |
| **Settings** | investigation window, thresholds (failed logons, brute force), business hours, score bands |
| **Alerts page** | *Add alert* and *Import JSON* (paste or choose a file with up to 500 alerts; nothing is imported if one is invalid) |

![Statistics](screenshots/23-admin-statistics.png)

## 8. Troubleshooting

| Symptom | Fix |
|---|---|
| "Session expired" | You were idle > 30 min — sign in again |
| "Too many failed sign-in attempts" | Wait ten minutes (or restart the server in development) |
| PDF export returns an error | `pip install reportlab` |
| Blank page / modules fail to load | Use a current Chrome, Edge, Firefox or Safari; check the server is running |
| Want fresh demo data | stop the app, delete `database/socassist.db`, start again (or `python manage.py seed --reset`) |
