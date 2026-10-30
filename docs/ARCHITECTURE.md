# SOCAssist — System Architecture

Diagrams use [Mermaid](https://mermaid.js.org/) (rendered natively by GitHub, GitLab, VS Code's Markdown preview and most
documentation tools). Paste any block into <https://mermaid.live> to export it as an image for the FYP report.

## 1. System architecture

```mermaid
flowchart LR
    subgraph Browser
        SPA["Single-page app<br/>(ES modules, no build step)"]
    end
    subgraph Flask["Flask application (backend/)"]
        direction TB
        SEC["Security layer<br/>sessions · CSRF · RBAC · CSP · throttling"]
        API["REST API<br/>alerts · investigations · entities · admin"]
        SVC["Services<br/>investigation workflow · alert parser · reports · stats · audit"]
        ENG["Correlation engine<br/>entities → evidence → rules → timeline/MITRE/graph"]
        TI["Threat-intel service<br/>(optional, fails safe)"]
        SEC --> API --> SVC
        API --> ENG
        ENG --> TI
    end
    DB[("SQLite<br/>16 tables")]
    DATA[["data/*.json<br/>simulated telemetry"]]
    EXT(("Optional reputation API"))
    SPA <-->|"JSON over HTTPS/HTTP"| SEC
    SVC --> DB
    ENG --> DB
    DATA -. "seed / import" .-> DB
    TI -. "timeout 3 s, never required" .-> EXT
```

**Layering rules** — `api/` only parses/validates HTTP and delegates; `services/` and `correlation/` are framework-independent
(they take a `DB` object and plain dicts), which is what makes them unit-testable without Flask; SQL lives in `models/`,
`services/` and `correlation/` and is always parameterised.

## 2. Use cases

```mermaid
flowchart LR
    A(["SOC Analyst"])
    M(["SOC Admin"])
    subgraph Analyst features
        U1(View dashboard)
        U2(Search and filter alerts)
        U3(Open investigation)
        U4(Review correlated evidence)
        U5(Select evidence)
        U6(Write findings and notes)
        U7(Choose verdict and actions)
        U8(Change case status)
        U9(Export report)
    end
    subgraph Admin features
        M1(Manage analysts)
        M2(Add / import / delete alerts)
        M3(Configure severity rules)
        M4(Manage threat-intel sources)
        M5(View statistics and audit log)
        M6(Tune engine settings)
    end
    A --> U1 & U2 & U3 & U4 & U5 & U6 & U7 & U8 & U9
    M -->|"all analyst features +"| A
    M --> M1 & M2 & M3 & M4 & M5 & M6
```

## 3. Investigation activity flow

```mermaid
flowchart TD
    S([Alert in queue]) --> F[Filter / search]
    F --> O[Click Investigate]
    O --> C["Case INV-YYYY-NNNNNN created<br/>status = INVESTIGATING"]
    C --> W["Engine builds workspace:<br/>entities, logons, network, process tree,<br/>related alerts, threat intel"]
    W --> R["Rules produce risk indicators<br/>+ mitigating context + heuristic priority"]
    R --> E{"Analyst reviews<br/>timeline and evidence"}
    E -->|needs more data| N[Add notes / manual evidence / PENDING]
    N --> E
    E --> V["Select evidence, write findings,<br/>choose ONE verdict, tick actions"]
    V --> T{"Escalate?"}
    T -->|yes| X[ESCALATED to Tier-2 / IR]
    T -->|no| D["RESOLVED<br/>(needs verdict + findings)"]
    X --> D
    D --> Z[CLOSED → report exported]
```

## 4. Sequence — opening an investigation

```mermaid
sequenceDiagram
    actor A as Analyst
    participant UI as SPA
    participant API as Flask API
    participant SVC as investigation_service
    participant ENG as correlation.engine
    participant DB as SQLite
    A->>UI: click "Investigate" on ALT-1001
    UI->>API: POST /api/investigations {alert_id} + X-CSRF-Token
    API->>API: session, idle timeout, CSRF, JSON checks
    API->>SVC: create_case(alert_id, user)
    SVC->>DB: INSERT investigations (case id), UPDATE alerts.status, INSERT audit_log
    SVC-->>API: INV-2026-000127
    API-->>UI: 201 {created: true}
    UI->>API: GET /api/investigations/INV-2026-000127
    API->>ENG: build_workspace(alert, settings, threat_intel)
    ENG->>DB: processes, logons, network events, related alerts
    ENG-->>API: indicators, priority, timeline, tree, MITRE, graph
    API-->>UI: investigation + alert + workspace JSON
    UI-->>A: Overview / Process / Timeline / Evidence tabs
```

## 5. Case status state machine

```mermaid
stateDiagram-v2
    [*] --> NEW
    NEW --> ASSIGNED
    NEW --> INVESTIGATING : Investigate (case created here)
    ASSIGNED --> INVESTIGATING
    ASSIGNED --> PENDING
    INVESTIGATING --> PENDING
    INVESTIGATING --> ESCALATED
    INVESTIGATING --> RESOLVED : needs verdict + findings
    PENDING --> INVESTIGATING
    PENDING --> ESCALATED
    PENDING --> RESOLVED : needs verdict + findings
    ESCALATED --> INVESTIGATING
    ESCALATED --> RESOLVED : needs verdict + findings
    RESOLVED --> CLOSED
    RESOLVED --> INVESTIGATING : reopen
    CLOSED --> INVESTIGATING : admin only
```

`NEEDS_INVESTIGATION` is a valid verdict but never allows resolving. Transitions are enforced in `services/investigation_service.py`
and covered by tests, so the rules hold even if someone calls the API directly.

## 6. Backend modules (class/module diagram)

```mermaid
classDiagram
    class Engine {
        +build_workspace(db, alert, settings, ti) dict
    }
    class Entities { +extract_entities(alert) }
    class Profiles { +user_profile() +host_profile() +ip_profile() }
    class ProcessTree { +find_alert_process() +build_tree() +parent_child_anomaly() }
    class CommandAnalysis { +analyze(cmd) +decode_encoded(b64) }
    class Rules { +run_rules(ctx) +compute_priority() }
    class Timeline { +build_timeline() }
    class Graph { +build_graph() }
    class Mitre { +technique(id) +split_ids() }
    class ThreatIntel { +lookup(indicator) +sources() }
    class InvestigationService { +create_case() +set_status() +set_verdict() +add_evidence_from_indicators() +add_note() +edit_note() }
    class ReportService { +build_report() +pdf_bytes() +csv_text() +json_text() }
    class AlertParser { +normalize_alert() +apply_severity_rules() }
    class Audit { +log() }
    Engine --> Entities
    Engine --> Profiles
    Engine --> ProcessTree
    Engine --> CommandAnalysis
    Engine --> Rules
    Engine --> Timeline
    Engine --> Graph
    Engine --> Mitre
    Engine --> ThreatIntel
    ProcessTree --> CommandAnalysis
    ReportService --> Engine
    InvestigationService --> Audit
    AlertParser --> CommandAnalysis
```

## 7. Correlation engine

### Pipeline

1. **Entity extraction** — user, host, source/destination IP, process, command line, plus URLs/IPs/domains found in text.
2. **Evidence collection** inside `[alert − before, alert + after]` (defaults 60 / 15 minutes, admin-tunable):
   logons matching the user, host *or* source IP; network events matching host, user *or* source IP; the alerting process
   (same host/name, closest in time) with its ancestors and descendants; alerts sharing host, user or IP within ±7 days;
   threat-intel lookups for external IPs/domains.
3. **Correlation rules** (below) turn the evidence into *indicators*.
4. **Priority score** — a documented heuristic.
5. **Presentation** — timeline, process tree, evidence graph, MITRE mapping.

### Correlation rules

| ID | Rule | Severity | MITRE |
|---|---|---|---|
| **R1** | PowerShell + encoded command → suspicious indicator | HIGH | T1059.001, T1027 |
| **R2** | PowerShell + ExecutionPolicy Bypass + external connection → raise priority | HIGH | T1059.001, T1071.001 |
| **R3** | ≥3 failed logons → successful logon → suspicious process → authentication correlation | MEDIUM/HIGH | T1078, T1110 |
| **R4** | Same IP in multiple alerts → related-activity indicator | LOW/MEDIUM | – |
| R5 | Unusual parent/child (Office → script host, remote-exec service → shell, …) | MEDIUM | T1204.002, T1566.001, T1021.002 |
| R6 | External network connection from the alerting process tree | MEDIUM | T1071.001 |
| R7 | Threat-intel reputation (**supporting only**, weight capped) | LOW–HIGH | – |
| R8 | Related alerts on the same host/user | LOW/MEDIUM | – |
| R9 | First occurrence of this process for the user | LOW | – |
| R10 | Activity outside business hours | LOW | – |
| R11 | ≥5 failed logons from one IP in 10 min; success after failures | MEDIUM/HIGH | T1110, T1078 |
| R12 | Endpoint-protection detection; executable from user-writable path | MEDIUM–CRITICAL | T1204.002 |
| R13 | Remote logon from a host that has other alerts (lateral movement) | HIGH | T1021.001/.002 |
| C1–C5 | **Mitigating** context: SCCM/Intune parent, managed deployment path, internal-only traffic, IT-ops account (only together with C1/C2), user's usual host | — | — |

Command-line analysis adds 16 checks (encoded command, policy bypass, IEX, download cradles, hidden window, Defender
tampering, credential dumping, shadow-copy deletion, scheduled tasks, Run keys, rundll32 from user paths, certutil, …). Encoded
payloads are **decoded as text for reading and never executed**.

### Priority score (heuristic, never a verdict)

Each indicator carries a weight *w* (CRITICAL 0.50 · HIGH 0.35 · MEDIUM 0.18 · LOW 0.06). The alert's own severity gives a prior
*p₀* (0.55 / 0.35 / 0.15 / 0.05). Independent evidence combines like a noisy-OR; threat intel is capped; mitigating context *m*
multiplies risk down:

```
risk  = 1 − (1 − p₀) · ∏(1 − wᵢ) · (1 − min(0.30, 1 − ∏(1 − w_ti)))
score = round(100 · risk · ∏(1 − mⱼ))          VERY HIGH ≥ 75 · HIGH ≥ 50 · MEDIUM ≥ 25 · LOW
```

The UI shows the breakdown line by line ("How the score was built") and states that it is a heuristic. Example results on the
dataset: ALT-1001 → 99 (VERY HIGH), ALT-1005 (internal typo-style failures) → 32 (MEDIUM), ALT-1011 (SCCM script) → 18 (LOW).

## 8. Frontend structure

```
frontend/
├── index.html                    shell (no inline scripts or styles — CSP friendly)
├── assets/css/main.css           design system, dark + light themes
├── assets/js/{api,ui,shell,charts,graph,app}.js
├── dashboard/  alerts/  investigations/  timeline/  evidence/  reports/  entities/  admin/
```

`ui.js` builds DOM with `h(tag, props, ...children)` and inserts all data as **text nodes**, so API content can never become markup.
`app.js` owns login, the shell and a hash router that lazy-loads one module per view.

## 9. Deployment notes

Development: `python run.py` (Flask server on loopback). For a real deployment put the app behind TLS with a production WSGI
server (e.g. `waitress-serve --call backend.app:create_app` or gunicorn), set `SOCASSIST_ENV=production`, a strong `SECRET_KEY`,
and consider PostgreSQL by replacing the thin `backend/database.py` layer.
