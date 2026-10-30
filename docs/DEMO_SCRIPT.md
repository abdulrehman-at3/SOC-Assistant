# SOCAssist — Demo Script (≈ 8 minutes)

Use a fresh database (`python manage.py seed --reset`) so case numbers match: the first new case is **INV-2026-000127**.
Have two browser windows ready: one as `analyst1`, one as `admin`.

## 0. Framing (30 s)
"A Tier-1 analyst gets hundreds of alerts. For each one they must answer *what happened, to whom, from where, what came before and
after, is it known-bad, and what do I do?* SOCAssist collects and correlates that evidence automatically — but the **verdict stays
with the analyst**."

## 1. Dashboard (45 s) — `analyst1`
Open **Dashboard**. Point at: 26 open · 3 critical · 1 investigating · 3 closed in 24 h, the severity donut, verdict donut and the
average investigation time. "Everything here is computed live from the database."

## 2. Find the alert (45 s)
**Alerts** → type `PowerShell` → four hits. Open **ALT-1001 Suspicious PowerShell Activity** — `WIN-PC-07` / `employee01` / `10.10.10.45`.
Show the command line: `-ExecutionPolicy Bypass -EncodedCommand …`. Click **Investigate** → **INV-2026-000127**.

## 3. The workspace tells the story (3 min)
1. **Overview** — priority **99 / VERY HIGH**, labelled *heuristic, not a verdict*. Expand *How the score was built*. Show the rules
   R1–R4 from the spec lighting up (encoded PowerShell, bypass + external connection, auth anomaly, same IP in several alerts).
2. **Process** — the **process tree** `explorer → winword → powershell → cmd / rundll32`, *Unusual parent* badge, decoded payload
   (`IEX (New-Object Net.WebClient).DownloadString(…)`) with the note "static decode — nothing is executed".
3. **Authentication** — 3 failed logons → success → suspicious PowerShell. 
4. **Timeline** — 00:18 login · 00:21 failures · 00:31:20 Word starts · 00:31:22 PowerShell · 00:31:23 external connection · alert generated.
5. **Related** — `ALT-1007` on **WIN-PC-09** shares the IP: the attacker pivoted. Open its case later to show credential dumping.
6. **MITRE** — T1059.001 PowerShell, T1204.002 User Execution, T1071.001 … each with the evidence it is based on.
7. **Entities** → IP `203.0.113.50`: reputation *malicious 87%* — "supporting evidence only; the platform keeps working if the provider is down".

## 4. Decide and document (1.5 min)
**Evidence** → tick the process, parent-process and network indicators → *Add selected evidence*; show the **evidence graph**.
**Analyst work** → findings: *"PowerShell was executed by WINWORD.EXE under employee01 with an encoded payload and execution-policy
bypass, followed by an external HTTPS connection."* → verdict **True Positive** → actions *Isolate endpoint* + *Escalate to Tier-2* →
**Escalate case**. Try **Resolve** first to show the guard ("verdict and findings required").

## 5. The same alert title, a different story (45 s)
Open **ALT-1011** (also "Suspicious PowerShell Activity"): priority **18 / LOW** because the engine found *mitigating context* —
launched by the SCCM agent, managed deployment path, only internal traffic, IT-ops account. "It shows its reasoning; the analyst can
still overrule it." Mention ALT-1010 (external RDP brute force with a malicious IP) as the opposite extreme.

## 6. Report (30 s)
**Report** tab → **PDF** (open it), mention JSON and CSV.

## 7. Admin and security (1 min) — `admin`
**Audit log** (everything you just did, no secrets), **Statistics**, **Severity rules**, **Threat intel** ("API keys are never stored —
only the environment-variable name"). As `analyst1` try `#/admin/analysts` → access denied; as `analyst2` open INV-…127 → read-only banner.

## Likely questions
* *Why not React?* — build-free, offline, strict CSP, fully testable here; the REST API is documented so React can be added.
* *Is the score a verdict?* — No; noisy-OR heuristic, capped threat intel, mitigating context, verdict only by the analyst (tested).
* *How do you prevent SQL injection / XSS / CSRF?* — parameterised SQL + whitelists; text-node rendering + CSP; synchroniser tokens. See `docs/TESTING.md`.
* *What if threat intel is down?* — provider calls time out in ≤ 3 s, results are cached, the engine continues with local evidence.
* *How would this scale?* — collectors → same tables; PostgreSQL; WSGI server; queue for enrichment.
