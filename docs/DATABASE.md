# SOCAssist — Database Design

SQLite, 16 tables, defined in [`database/schema.sql`](../database/schema.sql). All timestamps are ISO-8601 **UTC** text
(`2026-10-02T00:31:22`). Foreign keys are enforced (`PRAGMA foreign_keys = ON`); CHECK constraints guard every enumerated value
(severity, status, verdict, role, reputation).

## Entity-relationship diagram

```mermaid
erDiagram
    ANALYSTS ||--o{ INVESTIGATIONS : "owns"
    ANALYSTS ||--o{ NOTES : "writes"
    ANALYSTS ||--o{ EVIDENCE : "adds"
    ANALYSTS |o--o{ ALERTS : "assigned to"
    ALERTS ||--o{ INVESTIGATIONS : "investigated in"
    INVESTIGATIONS ||--o{ EVIDENCE : "contains"
    INVESTIGATIONS ||--o{ NOTES : "has"
    NOTES ||--o{ NOTE_HISTORY : "edit history"
    HOSTS ||..o{ ALERTS : "hostname"
    USERS ||..o{ ALERTS : "username"
    HOSTS ||..o{ PROCESSES : "hostname"
    HOSTS ||..o{ AUTHENTICATION_EVENTS : "hostname"
    HOSTS ||..o{ NETWORK_EVENTS : "hostname"
    USERS ||..o{ AUTHENTICATION_EVENTS : "username"
    THREAT_INTELLIGENCE }o..o{ NETWORK_EVENTS : "destination indicator"
    ANALYSTS ||..o{ AUDIT_LOG : "actor"

    ANALYSTS { int id PK  text username UK  text password_hash  text role  int active }
    USERS { int id PK  text username UK  text department  text status }
    HOSTS { int id PK  text hostname UK  text ip_address  text operating_system }
    ALERTS { int id PK  text alert_id UK  text severity  text status  text timestamp  text host  text username  text source_ip }
    PROCESSES { int id PK  text host  int pid  int parent_pid  text process_name  text command_line  text timestamp }
    AUTHENTICATION_EVENTS { int id PK  text username  text source_ip  text host  text status  text timestamp }
    NETWORK_EVENTS { int id PK  text host  text source_ip  text destination_ip  int port  text process  text timestamp }
    INVESTIGATIONS { int id PK  text case_id UK  text alert_id FK  int analyst_id FK  text status  text verdict  text findings }
    EVIDENCE { int id PK  int investigation_id FK  text evidence_type  text indicator_key }
    NOTES { int id PK  int investigation_id FK  int analyst_id FK  text note }
    NOTE_HISTORY { int id PK  int note_id FK  text previous_text }
    THREAT_INTELLIGENCE { int id PK  text indicator UK  text reputation  int confidence }
    AUDIT_LOG { int id PK  text ts  text actor  text action  text target_id }
```

Solid lines are enforced foreign keys; dotted lines are **natural-key relationships** (hostname / username / IP). Telemetry tables
deliberately use natural keys so that events correlate even when an asset is missing from the directory (a real-world situation:
unknown or rogue hosts).

## Data dictionary

| Table | Purpose | Notable columns |
|---|---|---|
| `analysts` | People who sign in | `password_hash` (PBKDF2, never returned by the API), `role` (`analyst`/`admin`), `active` |
| `users` | Monitored directory accounts | `department`, `title`, `status`, `last_login` |
| `hosts` | Monitored assets | `ip_address`, `operating_system`, `role`, `logged_in_user`, `security_status` (JSON) |
| `alerts` | Detections | all spec fields: `alert_id`, `title`, `description`, `severity`, `detection_rule`, `category`, `timestamp`, `source_ip`, `destination_ip`, `host`, `username`, `process`, `command_line`, `event_id`, `log_source`, `mitre_technique`, `status`, `assigned_analyst_id`, `created_at`, `updated_at` |
| `processes` | Process creation telemetry | `pid`, `parent_pid`, `parent_process`, `command_line`, `user`, start `timestamp` |
| `authentication_events` | Logons / failures | Windows `event_id` (4624/4625/4634), `auth_type`, `status`, `failure_reason` |
| `network_events` | Connections / DNS / firewall | `destination_ip`, `port`, `protocol`, `domain`, `process`, `pid`, `status` |
| `threat_intelligence` | Reputation cache | `indicator` (IP or domain), `reputation`, `confidence`, `abuse_reports`, `labels` (JSON), `source` |
| `ti_sources` | Reputation providers | `type`, `enabled`, `api_key_env` (**name of an env var, never a key**), `timeout_sec` |
| `severity_rules` | Admin "severity floor" rules | `field`, `operator` (contains/equals/regex), `value`, `severity` |
| `settings` | Engine tuning | key/JSON value (validated ranges) |
| `investigations` | Cases | `case_id` `INV-YYYY-NNNNNN`, `status`, `severity`, `verdict` (NULL until the analyst decides), `verdict_note/by/at`, `findings`, `recommended_actions` (JSON list), `action_notes`, `closed_at` |
| `evidence` | Evidence selected for a case | `evidence_type`, `description`, `severity`, `indicator_key` (engine indicator it came from; NULL = manual), `added_by` |
| `notes` / `note_history` | Analyst notes + full edit history | previous text, editor, time |
| `audit_log` | Who did what, when | `actor`, `actor_role`, `action`, `target_type/id`, `details` (JSON, secrets scrubbed), `ip_address` |

## Differences from the spec's sketch (and why)

| Spec sketch | Implemented | Reason |
|---|---|---|
| `alerts.host_id`, `alerts.user_id`, `processes.host_id` | `host` / `username` natural keys | correlation by name works for unknown assets; simpler joins |
| `users` = login accounts | `analysts` (login) vs `users` (monitored) | the spec uses "users" for monitored employees *and* analysts for investigations; separating avoids confusion |
| `investigations.recommended_action` (single) | `recommended_actions` JSON list + `action_notes` | the spec lets the analyst select several actions or write one |
| — | `note_history`, `audit_log`, `settings`, `severity_rules`, `ti_sources`, `threat_intelligence` | edit history, audit, admin configuration, optional intel (spec §§24, 4B, 37, 40) |

## Integrity rules enforced in code (and tested)

* one case per alert; case ids are allocated sequentially per year, with automatic retry if two requests collide (the id column is UNIQUE);
* a case cannot be `RESOLVED`/`CLOSED` without a final verdict (not `NEEDS_INVESTIGATION`) and ≥ 20 characters of findings;
* `verdict` is never written by the engine — only by `POST /investigations/<id>/verdict`;
* alert status mirrors the case status; alerts with a case cannot be deleted or re-statused directly;
* the last active admin cannot be demoted or deactivated.

## Moving to PostgreSQL

All SQL is standard apart from `julianday()` in `services/stats_service.py` and the `INSERT OR REPLACE` / `ON CONFLICT` upserts.
Replace `backend/database.py` (the `DB` wrapper) and adapt those few statements.
