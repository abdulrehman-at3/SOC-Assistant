# Writing up SOCAssist — FYP report & presentation guide

This repository already contains most of the material a final-year report needs. The table maps each report chapter to the
artefact you can lift from; **write the narrative in your own words** and cite real references.

## Suggested report structure

| Chapter | Content | Source material in this repo |
|---|---|---|
| 1 Introduction | Context (SOC alert fatigue), problem statement, objectives, scope, contribution | `docs/PROJECT_PROPOSAL.md` §§1–3 |
| 2 Literature / background | SOC tiers and triage, SIEM/EDR, MITRE ATT&CK, alert correlation, investigation timelines; related tools (e.g. TheHive, Splunk ES, Microsoft Sentinel incidents) — *compare and cite* | write yourself |
| 3 Requirements | Functional and non-functional requirements, use cases | `PROJECT_PROPOSAL.md` §§4–5, use-case diagram in `docs/ARCHITECTURE.md` §2 |
| 4 Design | Architecture, module design, correlation pipeline and rules, scoring heuristic, status state machine, database/ERD, API, UI design, security design | `docs/ARCHITECTURE.md`, `docs/DATABASE.md`, `docs/API.md`, `frontend/assets/css/main.css` (design tokens) |
| 5 Implementation | Technology choices and the React-vs-vanilla decision, key algorithms (process tree, command-line analysis, noisy-OR scoring, timeline merge), data generation, security controls | `backend/correlation/*`, README §§4–5, §9 |
| 6 Testing & evaluation | Test strategy, traceability to the spec checklist, security testing, results (124 tests + 9 UI checks), scenario evaluation | `docs/TESTING.md` |
| 7 Results & discussion | Walk through ALT-1001, ALT-1011 (false-positive candidate), ALT-1010 (brute force), ALT-1007/1008 (lateral movement); screenshots; strengths and limits | `docs/DEMO_SCRIPT.md`, `docs/screenshots/` |
| 8 Conclusion & future work | Achievements vs objectives; limitations; future work (collectors, ML ranking, SOAR, SSO/MFA, PostgreSQL) | README §10 |
| Appendices | API reference, schema, user manual, rule catalogue, dataset description | `docs/*`, `data/README.md` |

## Evaluation ideas that make the report stronger

1. **Scenario evaluation table** — for each seeded alert list the expected analyst outcome vs the engine's indicators, priority and
   rules triggered (the tests already assert most of this).
2. **Time-to-triage comparison** — time yourself (or classmates) investigating ALT-1001 manually from raw JSON files versus using the
   workspace; report the difference honestly.
3. **Rule ablation** — disable one rule at a time (edit `RULES` in `rules.py`) and show how the priority/explanations change.
4. **False-positive handling** — show how mitigating context moves ALT-1011 from HIGH-severity to LOW-priority and discuss the risk
   of over-trusting context (why C4 only applies together with C1/C2).
5. **Threat-model table** — assets, threats (SQLi, XSS, CSRF, brute force, privilege escalation, information leakage), controls, tests.

## Presentation outline (12–15 slides)

1. Title · 2. Problem (alert fatigue, manual pivoting) · 3. Objectives · 4. Solution overview (alert → verdict flow) ·
5. Architecture diagram · 6. Correlation engine (pipeline + rules R1–R4) · 7. Risk indicators & the heuristic score ·
8. **Live demo** (follow `docs/DEMO_SCRIPT.md`) · 9. Analyst-in-control design (verdict never automatic) ·
10. Security of the platform · 11. Testing results · 12. Limitations & future work · 13. Conclusion · 14. Q&A backup slides (ERD, API).

## Viva preparation

* Be ready to explain every correlation rule and the scoring formula on a whiteboard (README §4, ARCHITECTURE §7).
* Know why indicators are not verdicts, why threat intel is capped, and why the dataset uses documentation IP ranges and `.example` domains.
* Know the deviations from the spec's recommended stack and the reasons (README §9).
* Run the tests live (`python -m unittest discover -s tests -t .`) and open the audit log after the demo.
* Be honest about limits: simulated telemetry, single-node SQLite, rule-based (not ML) correlation.

## Diagrams for the report

Mermaid diagrams in `docs/ARCHITECTURE.md` and `docs/DATABASE.md` can be exported as SVG/PNG with <https://mermaid.live>
(paste the block, choose *Actions → PNG/SVG*), or with the Mermaid CLI: `npx @mermaid-js/mermaid-cli -i diagram.mmd -o diagram.png`.
