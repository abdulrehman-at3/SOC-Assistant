# SOCAssist — Project Proposal

**Title:** SOCAssist — Security Alert Investigation & Triage Platform
**Type:** SOC / Blue Team / Security Operations / Incident Triage
**One-line summary:** a web platform that automatically correlates user, host, IP, process, authentication, network and related-alert
evidence for each security alert into an investigation workspace, while keeping the final verdict under analyst control.

## 1. Problem statement

Security Operations Centres receive large numbers of alerts every day. A Tier-1 analyst must quickly decide whether an alert is a
genuine incident or expected activity. For a single alert such as *"HIGH — Suspicious PowerShell Activity — WIN-PC-07 / employee01 /
10.10.10.45 — 00:31:22"* the analyst has to manually discover: which user and host were involved, what process and command ran, what
happened before and after, whether the same IP appears elsewhere, whether the IP is known-bad, whether related authentication events
exist and whether other alerts involve the same assets. This evidence is spread over several tools, the work is repetitive,
error-prone and slow, and the reasoning is rarely recorded in a reusable form.

## 2. Objectives

1. Centralise alerts with search, filtering, severity and status management.
2. Automatically extract entities from an alert and collect/correlate the related evidence.
3. Present the evidence as a coherent investigation workspace: profiles, process tree, command-line analysis, authentication and network activity, related alerts, **timeline**.
4. Produce explainable **risk indicators**, a clearly-labelled heuristic priority, and an evidence-based **MITRE ATT&CK** mapping — *without* automatically declaring a verdict.
5. Support the analyst workflow: evidence selection, findings, notes with history, recommended actions, verdict, status and case management.
6. Generate professional investigation **reports** (PDF, JSON, CSV).
7. Be secure and auditable as a security application itself (RBAC, CSRF, validation, hashing, audit log).
8. Demonstrate the concept on a realistic simulated SOC dataset and validate it with automated tests.

## 3. Scope

**In scope:** two roles (SOC Analyst, SOC Admin); simulated telemetry datasets; alert ingestion (API/JSON); the correlation engine and
rules R1–R13; investigation workspace; reports; admin configuration; optional threat-intelligence enrichment; audit logging; test suite and documentation.

**Out of scope:** live collectors for real SIEM/EDR products; automated response/remediation (actions are recorded, not executed);
machine-learning detection; multi-tenancy, SSO/MFA; high-availability deployment.

## 4. Functional requirements

| ID | Requirement |
|---|---|
| FR-1 | Users authenticate with username/password; sessions expire after inactivity |
| FR-2 | Role-based access: analysts work cases; admins also manage accounts, alert data, rules, sources, settings, statistics, audit log |
| FR-3 | Dashboard with open/critical/investigating/closed counts, severity/category/source charts, verdict counts, average investigation time, open vs closed |
| FR-4 | Alert list with search (host, user, IP, keyword) and filters (severity, status, date, analyst, type, host, user, IP, verdict) |
| FR-5 | Alert ingestion (single, bulk JSON, SIEM field aliases) with validation and severity rules |
| FR-6 | One-click investigation creation with a unique case id `INV-YYYY-NNNNNN` |
| FR-7 | Automatic entity extraction (user, host, source/destination IP, process, command line, timestamp, IOCs) |
| FR-8 | Evidence collection and correlation for user, host, IP, process, authentication, network and related alerts |
| FR-9 | Process tree and command-line analysis with safe decoding of encoded commands |
| FR-10 | Chronological investigation timeline with adjustable window |
| FR-11 | Risk-indicator engine (rules R1–R13 + mitigating context) with a labelled heuristic priority score |
| FR-12 | MITRE ATT&CK mapping derived from rules and evidence |
| FR-13 | Analyst evidence panel, findings, notes with edit history |
| FR-14 | Verdict chosen by the analyst only (True Positive, False Positive, Benign, Needs Investigation) |
| FR-15 | Recommended actions (12 predefined + free text) |
| FR-16 | Status workflow NEW → ASSIGNED → INVESTIGATING → PENDING → ESCALATED → RESOLVED → CLOSED with guards |
| FR-17 | Investigation report as on-screen preview, PDF, JSON and CSV |
| FR-18 | Optional threat-intelligence lookup that never blocks or replaces local evidence |
| FR-19 | Evidence graph and audit log of every significant action |

## 5. Non-functional requirements

| ID | Category | Requirement |
|---|---|---|
| NFR-1 | Security | PBKDF2 hashing, CSRF protection, parameterised SQL, output encoding, CSP, throttling, no secrets in source control |
| NFR-2 | Integrity | Workflow rules enforced server-side (verdict + findings required to resolve; ownership; read-only closed cases) |
| NFR-3 | Performance | Workspace for one alert builds in well under a second on the demo dataset; list endpoints paginated |
| NFR-4 | Reliability | External provider failure degrades gracefully; consistent JSON errors; no stack traces to clients |
| NFR-5 | Usability | Single-page UI, dark/light themes, keyboard search shortcut, responsive layout, print stylesheet |
| NFR-6 | Maintainability | Layered modules, framework-independent engine, 124 automated tests, documented API and schema |
| NFR-7 | Portability | Runs on Windows/macOS/Linux with two pip packages; no Node/Docker/database server required; works offline |
| NFR-8 | Auditability | Append-only audit log with actor, action, target, time and IP; secrets scrubbed |

## 6. Technology

Python · Flask · SQLite · ReportLab · vanilla JavaScript (ES modules) · unittest/pytest · Playwright (UI check) — rationale in README §9.

## 7. Milestones (as delivered)

| Phase | Delivered |
|---|---|
| 1 | Login, dashboard, alert list/detail, investigation creation |
| 2 | User, host, IP and process investigation |
| 3 | Evidence correlation, timeline, related alerts, risk indicators |
| 4 | Notes, findings, verdict, recommended action, case status |
| 5 | MITRE mapping, threat intelligence, PDF report, analytics + advanced features (process tree, evidence graph, audit log) |
