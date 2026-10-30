# SOCAssist — Testing Documentation

## 1. Strategy

| Level | Tooling | Where | Count |
|---|---|---|---|
| Unit (pure logic) | `unittest` (pytest-compatible) | `tests/test_unit.py` | 21 |
| API / integration (Flask test client, real SQLite copy per test) | same | `test_auth`, `test_alerts`, `test_investigations`, `test_reports_admin` | 58 |
| Correlation (engine on the seeded scenarios) | same | `tests/test_correlation.py` | 24 |
| Security (injection, XSS, authN/authZ, headers, data leakage) | same | `tests/test_security.py` | 21 |
| UI end-to-end (real browser) | Playwright + headless Chromium | `tests/e2e_ui_check.py` | 9 checks |
| **Total automated** | | | **124 + 9** |

Isolation: a seeded template database is built once and **copied for every test**, so tests never affect each other and run in
about five seconds. Password hashing uses 1 000 iterations in tests only (production default is 600 000).

```bash
python -m unittest discover -s tests -t . -v              # all 124 tests (or: pytest -q)
python -m unittest tests.test_correlation -v              # one module
pip install playwright && playwright install chromium
python tests/e2e_ui_check.py --shots docs/screenshots     # browser checks + screenshots
```

**Latest result:** `Ran 124 tests … OK` · `9/9 UI checks passed; 0 unexpected console/API problems`.

## 2. Test plan mapped to the specification checklist (§42)

### Authentication
| Checklist item | Test |
|---|---|
| Valid login | `AuthTests.test_valid_login` |
| Invalid login | `test_invalid_password_and_unknown_user_return_same_generic_error` |
| Empty credentials | `test_empty_credentials_rejected` |
| Unauthorized dashboard access | `test_unauthorized_access_is_blocked`, `AuthorizationTests.test_anonymous_users_are_denied_everything` |
| Session expiration | `test_session_expires_after_inactivity` |
| (extra) CSRF, throttling, cookie flags, password change/policy, deactivated users, hashing | `test_csrf_token_required…`, `test_login_is_throttled…`, `test_session_cookie_is_hardened`, `test_change_password…`, `test_deactivated_account…`, `test_passwords_are_stored_hashed` |

### Alerts
| Checklist item | Test |
|---|---|
| Create alert | `AlertWriteTests.test_admin_creates_alert…`, `test_parser_accepts_common_siem_field_names`, `test_bulk_import_is_all_or_nothing` |
| View alert | `AlertQueryTests.test_view_alert_contains_every_spec_field` |
| Search alert (host / user / IP / keyword) | `test_search_by_host_user_ip_and_keyword` |
| Filter alert (severity, status, host, user, IP, analyst, verdict, type, date) | `test_filters`, `test_sorting` |
| Change alert status | `test_alert_status_rules_without_an_investigation`, `test_assignment_permissions` |

### Investigation
| Checklist item | Test |
|---|---|
| Create investigation (case id `INV-YYYY-NNNNNN`) | `CaseLifecycleTests.test_create_case_assigns_id_owner_and_status`, `test_creating_twice_returns_the_same_case` |
| Assign analyst | `OwnershipTests.test_reassign_case_is_admin_only` |
| Add evidence / add note | `EvidenceNotesTests.test_add_evidence_from_engine_indicators`, `test_manual_evidence_validation_and_removal`, `test_notes_with_edit_history` |
| Add findings / recommended action | `test_findings_actions_and_action_notes` |
| Change status / close investigation | `VerdictStatusTests.test_status_workflow_and_close_guards`, `test_closed_case_is_read_only_until_admin_reopens` |
| Add verdict (analyst only, exactly one, never automatic) | `test_verdict_is_chosen_by_the_analyst_only`, `PrimaryScenarioTests.test_priority_is_a_labelled_heuristic_not_a_verdict` |

### Correlation
| Checklist item | Test (`test_correlation.py`) |
|---|---|
| User / Host / IP correlation | `test_user_correlation`, `test_host_correlation`, `test_ip_correlation_and_threat_intel_are_supporting_only` |
| Process correlation (+ tree, command line) | `test_process_correlation_and_tree`, `test_command_line_analysis_flags_without_declaring_malicious` |
| Authentication / network correlation | `test_authentication_correlation`, `test_network_correlation` |
| Related-alert correlation | `test_related_alert_correlation` |
| Rules R1–R4 (spec §36) | `test_spec_correlation_rules_r1_to_r4_fire` |
| Timeline, MITRE, graph | `test_timeline_is_chronological_and_tells_the_story`, `test_mitre_mapping_is_evidence_based`, `test_evidence_graph_is_consistent` |
| Other scenarios (false positive, brute force, lateral movement, malware, persistence) | `OtherScenarioTests.*` |
| Threat intel optional / fails safe | `ThreatIntelFallbackTests.*` |

### Security
| Checklist item | Test |
|---|---|
| SQL injection | `InjectionTests.test_sql_injection_in_search_and_filters_is_inert`, `test_sort_parameter_cannot_inject_sql`, `test_like_wildcards_are_treated_literally`, `test_path_parameters_are_validated` |
| XSS | `XssTests.test_markup_round_trips_as_inert_json_data`, `test_csp_forbids_inline_and_foreign_scripts`, `test_frontend_never_uses_html_injection_sinks`, `test_no_external_resources_are_loaded` |
| Authentication / authorization | `AuthorizationTests.*` (analyst denied every admin route; case ownership; last-admin protection) |
| API validation | `ValidationAndErrorTests.test_malformed_and_oversized_input_is_rejected_cleanly`, alert/evidence/note/settings validation tests |
| Sensitive-data protection | `SensitiveDataTests.*` (no hashes in any response, audit log scrubs secrets, API keys never stored, CSV formula injection) |
| Error handling / information leakage | `test_errors_are_json_without_stack_traces`, `test_unexpected_server_errors_do_not_leak_details`, `test_static_server_cannot_read_outside_the_frontend_folder`, `test_security_headers_everywhere` |

### Reports, admin, UI
`ReportTests` (JSON sections, CSV, PDF signature, download header, audit of exports) · `AdminAccountTests`, `AdminConfigTests` (rules,
sources, settings, dashboard numbers, entity endpoints, search) · `tests/e2e_ui_check.py` (login error, KPI cards, search, investigate →
`INV-2026-000127`, process tree, evidence selection, verdict/notes/actions/escalation, RBAC in the UI, admin pages, audit log, zero console errors).

## 3. Security testing notes

* **SQL injection** — nine payload families (`' OR '1'='1`, `UNION SELECT password_hash…`, stacked statements, wildcard characters)
  are sent to every free-text filter, and `sort`/`order`/path parameters are attacked separately; the tables survive and no hash leaks.
  Root cause prevention: bound parameters everywhere, whitelisted sort expressions, escaped `LIKE`.
* **XSS** — the API stores text verbatim and returns `application/json` + `nosniff`; the UI renders with text nodes only. A test
  scans every frontend file for `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, inline
  `on…=` handlers and inline `style` attributes; CSP forbids inline/eval/foreign scripts as a second layer.
* **CSRF** — every state-changing route (including login) rejects a missing/forged `X-CSRF-Token`.
* **Brute force** — 5 failed logins per IP+username / 10 minutes → `429`; a locked account stays locked even for the right password.
* **Manual checks worth doing in the viva**: open the browser dev-tools network tab (no third-party requests, no console errors);
  try `curl` without a CSRF token; edit a note with `<img onerror>`; look at the Audit log after your demo.

## 4. Specification traceability

| Spec § | Topic | Implementation |
|---|---|---|
| 4 | Roles | `authentication/security.py` (`role_required`), admin UI |
| 5 | Dashboard | `services/stats_service.py`, `frontend/dashboard` |
| 6–7 | Alert management, severity | `api/alerts.py`, `models/alerts.py`, `services/alert_parser.py`, severity rules |
| 8 | Workspace | `frontend/investigations/workspace.js`, `api/investigations.py` |
| 9–12 | User / host / IP / process investigation | `correlation/profiles.py`, `process_tree.py`, `frontend/entities` |
| 13 | Process tree | `correlation/process_tree.py`, `assets/js/graph.js` |
| 14 | Command-line analysis | `correlation/command_analysis.py` |
| 15–17 | Authentication, network, related alerts | `correlation/engine.py` |
| 18 | Timeline | `correlation/timeline.py`, `frontend/timeline` |
| 19–20 | Correlation engine, risk indicators | `correlation/engine.py`, `rules.py` |
| 21 | MITRE ATT&CK | `correlation/mitre.py` |
| 22–24 | Evidence panel, findings, notes (+history) | `services/investigation_service.py`, `frontend/evidence` |
| 25–28 | Verdict, actions, status, case management | same service + `models/constants.py` |
| 29 | Search & filtering | `models/alerts.py`, `api/entities.py` (`/search`) |
| 30 | Reports (PDF/JSON/CSV) | `services/report_service.py`, `frontend/reports` |
| 31–32 | Data sources, database | `data/`, `database/schema.sql`, `services/ingest.py` |
| 33–35 | Stack, architecture, API | `docs/ARCHITECTURE.md`, `docs/API.md` |
| 36–37 | Correlation rules, threat intel | `correlation/rules.py`, `threat_intel/service.py` |
| 38 | Sample investigation | ALT-1001 → `INV-2026-000127` (data + tests + demo script) |
| 39 | MVP phases 1–5 | all delivered |
| 40 | Advanced features | process tree, MITRE, threat intel, timeline, evidence graph, case reports, audit log |
| 41 | Security requirements | README §5, tests above |
| 42 | Testing checklist | §2 above |
| 43–44 | Deliverables, documentation | repository layout, `docs/` |
