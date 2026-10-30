# SOCAssist — REST API Reference

Base URL `http://127.0.0.1:5000`. JSON in, JSON out. The browser UI uses exactly this API, so any other client (a React app, a
script, a SOAR playbook) can do the same.

## Conventions

| Topic | Rule |
|---|---|
| **Authentication** | Session cookie (`socassist_session`, `HttpOnly`, `SameSite=Strict`). Obtain it with `POST /api/auth/login`. |
| **CSRF** | `GET /api/auth/csrf` returns a token; send it as header **`X-CSRF-Token`** on every `POST`/`PUT`/`DELETE` (including login). Missing/invalid → `403 csrf_failed`. |
| **Content type** | Bodies must be `application/json` (else `415`). Max body 2 MB (else `413`). |
| **Idle timeout** | 30 min (configurable) → `401 session_expired`. |
| **Roles** | `analyst` and `admin`. Admin-only routes return `403 forbidden` for analysts; no session → `401`. |
| **Errors** | `{"error": {"code": "validation_error", "message": "…", "fields": {"title": "Required"}}}` — codes: `validation_error` 400 · `unauthorized`/`invalid_credentials`/`session_expired` 401 · `csrf_failed`/`forbidden` 403 · `not_found` 404 · `conflict` 409 · `rate_limited` 429 (`Retry-After`) · `internal_error` 500 (no details leaked). |
| **Pagination** | `page` (default 1), `per_page` (default 25, max 100; audit max 200) → `{items, total, page, per_page, pages}`. |
| **Times** | ISO-8601 UTC strings. |

## Authentication

| Method & path | Role | Description |
|---|---|---|
| `GET /api/auth/csrf` | – | CSRF token for the current session |
| `GET /api/auth/session` | – | Always `200`: `{authenticated, user?, csrf_token?}` (used by the SPA on start) |
| `POST /api/auth/login` | – | `{username, password}` → `{user, csrf_token}`; throttled after 5 failures / 10 min per IP+username |
| `POST /api/auth/logout` | any | Ends the session |
| `GET /api/auth/me` | any | Current user (401 when anonymous) |
| `POST /api/auth/change-password` | any | `{current_password, new_password}` (policy: ≥10 chars, upper, lower, digit, symbol) |

## Alerts

| Method & path | Role | Description |
|---|---|---|
| `GET /api/alerts` | any | List. Filters: `q` (alert id, title, description, host, user, IPs, process, command line, rule, category, source), `severity`, `status` (comma lists), `host`, `user`, `ip`, `analyst`, `verdict`, `alert_type` (detection rule), `category`, `log_source`, `date_from`, `date_to`, `unassigned=1`; `sort` ∈ timestamp, severity, status, host, username, title, alert_id; `order` asc/desc |
| `GET /api/alerts/facets` | any | Distinct rules, hosts, users, categories, sources, analysts (for filter controls) |
| `GET /api/alerts/<alert_id>` | any | `{alert, investigation}` |
| `POST /api/alerts` | admin | Create one alert (field aliases such as `src_ip`, `hostname`, `user`, `level` accepted); severity-floor rules applied; always starts `NEW` |
| `POST /api/alerts/bulk` | admin | `{alerts: [...]}` up to 500, **all-or-nothing** |
| `PUT /api/alerts/<id>` | any / admin | Analyst: `status` ∈ NEW/ASSIGNED (only without a case), `assigned_analyst_id` (self). Admin: also `title, description, severity, detection_rule, category, mitre_technique`, assign anyone |
| `DELETE /api/alerts/<id>` | admin | Only alerts without an investigation |

## Investigations

| Method & path | Role | Description |
|---|---|---|
| `GET /api/investigations` | any | List. Filters `q`, `status`, `severity`, `verdict`, `analyst`, `mine=1`, `open=1`, `date_from/to`; sorts `updated_at, created_at, case_id, status, severity` |
| `GET /api/investigations/meta` | any | Allowed statuses, verdicts, recommended actions |
| `POST /api/investigations` | any | `{alert_id}` → `201 {created: true, investigation}` or `200 {created: false}` if a case exists. Case id `INV-YYYY-NNNNNN`; creator becomes owner; status `INVESTIGATING` |
| `GET /api/investigations/<case_id>` | any | **Workspace**: `{investigation (+evidence, notes, can_edit, allowed_transitions), alert, workspace}` — see below |
| `PUT /api/investigations/<case_id>` | owner / admin | Any of `findings`, `recommended_actions` (predefined list), `action_notes`, `status` (workflow rules), `analyst_id` (admin) |
| `POST /api/investigations/<case_id>/verdict` | owner / admin | `{verdict: TRUE_POSITIVE\|FALSE_POSITIVE\|BENIGN\|NEEDS_INVESTIGATION, note?}` |
| `GET /api/investigations/<case_id>/evidence` | any | `{evidence, candidates}` — candidates are the engine's indicators with `selected` flags |
| `POST /api/investigations/<case_id>/evidence` | owner / admin | `{indicator_keys: [...]}` (validated against the engine) **or** manual `{evidence_type, description, severity?, source?, timestamp?}` |
| `DELETE /api/investigations/<case_id>/evidence/<id>` | owner / admin | Remove one item |
| `GET/POST /api/investigations/<case_id>/notes` | any / owner·admin | List / add (`{note}` ≤ 4000 chars) |
| `PUT /api/investigations/<case_id>/notes/<id>` | author / admin | Edit; previous text kept in `history` |
| `GET /api/investigations/<case_id>/timeline` | any | Optional `before` (1–720) / `after` (1–240) minutes |
| `GET /api/investigations/<case_id>/report?format=pdf\|json\|csv` | any | Report; add `download=1` for JSON as attachment. Every export is audit-logged |

### Workspace object

```jsonc
{
  "window": {"from": "…", "to": "…"},
  "entities": {...},                       // extracted user/host/IPs/process/command line/IOCs
  "user": {...}, "host": {...},            // profiles (spec §9, §10)
  "source_ip": {...}, "destination_ip": {...},   // IP profile + threat intel (spec §11)
  "process": {...}, "command_analysis": {"flags": [...], "decoded": "...", "urls": [...]},
  "process_tree": {"root": {...nested children...}, "path": ["explorer.exe", "winword.exe", "powershell.exe"]},
  "authentication": [...], "network": [...], "related_alerts": [...],
  "timeline": [{"timestamp", "type", "title", "detail", "severity", "key", "suspicious", "offset_seconds"}],
  "indicators": [{"key", "title", "severity", "kind": "risk|context", "rule": "R1", "description", "supporting", "selected", "techniques"}],
  "priority": {"score": 99, "label": "VERY HIGH", "note": "Heuristic … NOT a verdict.", "breakdown": [...]},
  "rules_triggered": [{"id": "R1", "name": "…"}],
  "mitre": [{"id": "T1059.001", "name": "…", "tactic": "Execution", "because": ["…"], "url": "…"}],
  "threat_intel": [...], "graph": {"nodes": [...], "edges": [...]}
}
```

## Entities, search, dashboard

| Method & path | Description |
|---|---|
| `GET /api/users/<username>` | user profile (department, status, last login, failed logons, hosts used, recent auth/alerts, risk indicators) |
| `GET /api/hosts/<hostname>` | host profile (OS, IP, logged-in user, running processes, recent events/alerts, connections, security status) |
| `GET /api/ip/<ip>` | classification (private/public/internal/external), threat intel, alerts/logons/network counts |
| `GET /api/search?q=` | grouped results: alerts, investigations, hosts, users, IPs (min 2 chars) |
| `GET /api/dashboard` | `cards`, `alerts_by_severity/category/source`, `top_hosts`, `verdicts`, `avg_investigation_minutes`, `investigations`, `trend`, `recent_alerts` |

## Administration (admin only)

| Method & path | Description |
|---|---|
| `GET/POST /api/admin/analysts`, `PUT/DELETE /api/admin/analysts/<id>` | manage accounts (DELETE = deactivate; cannot remove the last admin or yourself) |
| `GET/POST /api/admin/severity-rules`, `PUT/DELETE …/<id>` | severity-floor rules (`field`, `operator`, `value`, `severity`, `enabled`) |
| `GET/POST /api/admin/ti-sources`, `PUT/DELETE …/<id>` | threat-intel providers (`api_key_env` is the *name* of an environment variable) |
| `GET/PUT /api/admin/settings` | engine settings with validated ranges |
| `GET /api/admin/audit` | filters `actor`, `action` (prefix), `q`, `date_from`, `date_to` |
| `GET /api/admin/stats` | workload per analyst, case status counts, verdicts, average time |

## Example session (curl)

```bash
JAR=/tmp/jar; B=http://127.0.0.1:5000
T=$(curl -s -c $JAR $B/api/auth/csrf | python -c "import sys,json;print(json.load(sys.stdin)['csrf_token'])")
T=$(curl -s -b $JAR -c $JAR -H "X-CSRF-Token: $T" -H 'Content-Type: application/json' \
      -d '{"username":"analyst1","password":"Watchtower#Soc2026"}' $B/api/auth/login | python -c "import sys,json;print(json.load(sys.stdin)['csrf_token'])")
curl -s -b $JAR -H "X-CSRF-Token: $T" -H 'Content-Type: application/json' -d '{"alert_id":"ALT-1001"}' $B/api/investigations
curl -s -b $JAR "$B/api/investigations/INV-2026-000127/report?format=pdf" -o report.pdf
```
