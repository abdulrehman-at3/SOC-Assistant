# SOCAssist — Security Alert Investigation & Triage Platform

SOCAssist helps a **Tier-1 SOC analyst** move from an alert to a defensible verdict:

```
Alert → Entity extraction → Evidence collection → Correlation → Timeline & risk indicators
      → Analyst findings → Analyst verdict → Recommended action → Investigation report
```

It centralises alerts, automatically correlates the **user, host, IP, process, authentication, network and related-alert
evidence** behind each one into a single *investigation workspace*, and keeps the **final verdict under the analyst's control** —
the platform produces indicators and a clearly-labelled heuristic priority score, never a verdict.

![Investigation workspace](docs/screenshots/05-workspace-overview.png)

| | |
|---|---|
| **Backend** | Python 3.9+ (developed and tested on 3.12), Flask, SQLite, ReportLab (PDF) |
| **Frontend** | Dependency-free JavaScript (ES modules) served by Flask — no Node, no build step, works offline |
| **Data** | Simulated SOC environment in `data/*.json` (reserved documentation IPs and `.example` domains only) |
| **Quality** | 124 automated tests (unit, API, correlation, security) + a 9-step browser end-to-end check |

---

## 1. Quick start

```bash
# 1. create an environment and install the two runtime dependencies
python -m venv .venv
source .venv/bin/activate            # Windows PowerShell:  .venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. start (the first run creates the database and loads the demo dataset automatically)
python run.py

# 3. open http://127.0.0.1:5000
```

Optional: `cp .env.example .env` and set your own `SECRET_KEY` (otherwise a random one is generated at every start, which just
means sessions reset when you restart).

### Demo accounts (development only)

| Role | Username | Password |
|---|---|---|
| SOC Admin | `admin` | `Guardian#Soc2026` |
| SOC Analyst | `analyst1` | `Watchtower#Soc2026` |
| SOC Analyst | `analyst2` | `Watchtower#Soc2026` |

These are published demo credentials. Change them (Admin → Analysts) or set `DEMO_ADMIN_PASSWORD` / `DEMO_ANALYST_PASSWORD`
before sharing the app. With `SOCASSIST_ENV=production` nothing is auto-seeded and `SECRET_KEY` is mandatory — create your first
admin with `python manage.py create-admin <name>`.

---

## 2. Five-minute demo (the spec's sample investigation)

1. Sign in as **analyst1** → **Dashboard**: 26 open alerts, 3 critical, 1 investigating, 3 closed today.
2. **Alerts** → search `PowerShell` → open **ALT-1001 – Suspicious PowerShell Activity** (`WIN-PC-07`, `employee01`, `10.10.10.45`).
3. Click **Investigate** → case **`INV-2026-000127`** opens in the workspace.
4. **Overview**: priority 99/100 *(heuristic, not a verdict)*, 14 risk indicators, correlation rules R1–R4 triggered.
5. **Process** tab: `explorer.exe → winword.exe → powershell.exe → {cmd.exe, rundll32.exe}`, decoded `-EncodedCommand` payload.
6. **Authentication** tab: 3 failed logons → success → suspicious PowerShell.  **Timeline** tab: the whole story in order.
7. **Evidence** tab: tick indicators → *Add selected evidence*; see the evidence graph.
8. **Analyst work**: write findings, pick **one** verdict, tick recommended actions, **Escalate case**.
9. **Report** tab → export **PDF / JSON / CSV**.
10. Sign in as **admin** to see the audit log, statistics, severity rules and threat-intel sources.

A second scenario worth showing: **ALT-1011** (same alert title, but a legitimate SCCM deployment script) scores **18/100** because
the engine records *mitigating context* — the analyst can still disagree, which is the point.
More in [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md).

---

## 3. Feature overview

**Alert management** — searchable/filterable queue (severity, status, analyst, rule, host, user, IP, verdict, category, source,
date), alert detail, admin ingestion (single, bulk JSON, SIEM-style field aliases), configurable **severity-floor rules**.

**Investigation workspace** — alert summary · user / host / IP profiles · process info + **process tree** · **command-line analysis**
with safe Base64 decoding · authentication events · network activity · related alerts · **timeline** · **risk indicators** ·
**MITRE ATT&CK mapping** · threat-intel panel · **evidence graph**.

**Analyst workflow** — evidence selection, findings, notes with **edit history**, 12 recommended actions + free text, exactly-one
**verdict** (never auto-selected), status workflow `NEW → ASSIGNED → INVESTIGATING → PENDING → ESCALATED → RESOLVED → CLOSED` with guards,
ownership rules, case IDs `INV-YYYY-NNNNNN`.

**Reporting** — on-screen preview, print, **PDF**, **JSON**, **CSV** (formula-injection safe).

**Administration** — analysts (create / edit / reset password / deactivate), severity rules, threat-intel sources, engine settings,
investigation statistics, searchable **audit log**.

---

## 4. The correlation engine (the technical core)

`backend/correlation/` turns one alert into a full investigation context:

| Stage | Module | What it does |
|---|---|---|
| Entity extraction | `entities.py` | user, host, source/destination IP, process, command line, URLs/IPs/domains found in text |
| Evidence collection | `engine.py`, `profiles.py` | logons, network events, processes, alerts, threat intel inside a configurable window (default −60 / +15 min) |
| Process analysis | `process_tree.py`, `command_analysis.py` | ancestor chain + descendants, parent/child anomalies, 16 command-line checks, safe decode of `-EncodedCommand` |
| Correlation rules | `rules.py` | R1–R13 risk rules + C1–C5 **mitigating** rules ([list](docs/ARCHITECTURE.md#correlation-rules)) |
| Scoring | `rules.py` | noisy-OR heuristic, threat intel capped at 0.30, mitigating context multiplies risk down |
| Presentation | `timeline.py`, `graph.py`, `mitre.py` | chronological timeline, evidence graph, evidence-based ATT&CK mapping |

Design principles taken from the spec and enforced in code and tests: indicators not verdicts · threat intel is *supporting
evidence only* and optional · the app keeps working when a provider is down · every claim shows the evidence behind it.

---

## 5. Security of the platform itself

Password hashing (PBKDF2-SHA256, 600 000 iterations, salted) · password policy · login throttling · constant-time user-enumeration
defence · session fixation protection · idle timeout + absolute lifetime · `HttpOnly` / `SameSite=Strict` cookies ·
**CSRF** synchroniser tokens on every state-changing request · role-based access control and per-case ownership · server-side
validation of every field · **parameterised SQL only** (sort/filter columns whitelisted; LIKE wildcards escaped) · output encoding
by construction (the UI never uses `innerHTML`; a test enforces it) · strict **CSP** (`script-src 'self'`, no inline code), `X-Frame-Options`,
`nosniff`, `Referrer-Policy`, `Cache-Control: no-store` on the API · generic JSON errors without stack traces · secrets only via
environment variables, API keys never stored · append-only **audit log** with secret scrubbing · CSV/PDF export hardening.
Details and test mapping: [`docs/TESTING.md`](docs/TESTING.md).

---

## 6. Configuration (`.env`)

| Variable | Default | Meaning |
|---|---|---|
| `SOCASSIST_ENV` | `development` | `production` requires `SECRET_KEY`, disables auto-seed, enables secure cookies/HSTS |
| `SECRET_KEY` | random per start | signs session cookies — set a long random value for stable sessions |
| `DATABASE_PATH` | `database/socassist.db` | SQLite file |
| `SESSION_IDLE_MINUTES` | `30` | inactivity timeout |
| `PASSWORD_HASH_METHOD` | `pbkdf2:sha256:600000` | Werkzeug hash method |
| `LOGIN_MAX_ATTEMPTS` / `LOGIN_WINDOW_SECONDS` | `5` / `600` | throttling |
| `ABUSEIPDB_API_KEY` | – | optional reputation source (enable it under Admin → Threat intel) |
| `SOCASSIST_HOST` / `SOCASSIST_PORT` | `127.0.0.1` / `5000` | bind address (loopback by default) |

Engine behaviour (window sizes, thresholds, business hours, score bands) is editable at runtime under **Admin → Settings**.

---

## 7. Project layout

```
SOCAssist/
├── backend/
│   ├── api/               REST blueprints: alerts, investigations, entities/search/dashboard, admin
│   ├── authentication/    passwords, sessions, CSRF, RBAC decorators, login routes
│   ├── correlation/       entities · profiles · process_tree · command_analysis · rules · timeline · graph · mitre · engine
│   ├── models/            constants + alert / investigation queries
│   ├── services/          investigation workflow, alert parser, reports (PDF/JSON/CSV), stats, audit, settings, seeding
│   ├── threat_intel/      optional reputation lookups with graceful fallback
│   └── app.py             Flask factory: security headers, error handling, SPA hosting
├── frontend/              dashboard/ alerts/ investigations/ timeline/ evidence/ reports/ entities/ admin/ assets/
├── database/schema.sql    SQLite schema (see docs/DATABASE.md)
├── data/                  alerts, users, hosts, processes, authentication, network_events, threat_intelligence, investigations (*.json) + generator
├── tests/                 124 unittest/pytest-compatible tests + e2e_ui_check.py (Playwright)
├── docs/                  proposal, architecture, database, API, testing, user manual, demo script, report guide, screenshots
├── manage.py  run.py  requirements.txt  .env.example
```

---

## 8. Testing

```bash
python -m unittest discover -s tests -t . -v        # 124 tests, ~5 s  (pytest also works)
pip install playwright && playwright install chromium
python tests/e2e_ui_check.py --shots docs/screenshots   # 9 browser checks + screenshots
```

---

## 9. Spec coverage and deliberate deviations

All 45 sections of the project specification are implemented (mapping table in
[`docs/TESTING.md`](docs/TESTING.md#specification-traceability)). Deliberate choices that differ from the *recommended* stack:

* **Frontend is plain JavaScript modules instead of React + Tailwind.** The spec lists the stack as a recommendation. A build-free
  UI runs with one command, works offline, satisfies a strict CSP, and could be tested end-to-end here. The REST API is
  frontend-agnostic ([`docs/API.md`](docs/API.md)), so a React client can be added without touching the backend.
* **Raw `sqlite3` with parameterised queries instead of an ORM**, and event tables reference hosts/users by natural key
  (hostname / username) so telemetry correlates even when an asset is missing from the directory.
* **Session cookies instead of JWT** (the spec allows either) — simpler to revoke and not readable by scripts.
* Extra tables beyond the spec's list: `analysts`, `note_history`, `audit_log`, `settings`, `severity_rules`, `ti_sources`,
  `threat_intelligence`.

## 10. Limitations and ideas for future work

* Telemetry is **simulated**; a production deployment would add collectors/connectors (Sysmon/EDR/SIEM APIs) feeding the same tables.
* Single-node SQLite and Flask's development server are intended for the FYP/demo; use PostgreSQL + a WSGI server (gunicorn/waitress) behind TLS for real use.
* Correlation is rule-based by design (explainable); anomaly baselines or ML ranking could be layered on top.
* Not implemented: SSO/MFA, per-tenant isolation, SOAR actions (the recommended actions are *recorded*, not executed).

---

*SOCAssist is an educational project. All hosts, users, IPs, domains and "malware" names in the dataset are fictional; command lines
are detection samples and nothing in the project executes them.*
