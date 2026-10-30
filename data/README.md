# Simulated SOC dataset

`generate_dataset.py` writes every `*.json` file in this folder deterministically (same output on every run):

| File | Content |
|---|---|
| `alerts.json` | 30 alerts: the spec's primary scenario (ALT-1001..1003), lateral movement, ransomware indicator, brute force, persistence, a legitimate admin script (false-positive candidate), history and background noise |
| `users.json`, `hosts.json` | 13 directory users, 16 hosts (12 workstations, 4 servers) with security status |
| `processes.json` | process starts with parent PID/name and command lines (used for process trees) |
| `authentication.json` | Windows-style logons / failures (4624, 4625, 4634) |
| `network_events.json` | Sysmon/firewall/DNS style connections |
| `threat_intelligence.json` | simulated reputation records |
| `investigations.json` | six already-worked cases (INV-2026-000121..126) so statistics and history are not empty |

**Safety by construction:** every external IP is from the RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24), every domain uses the reserved `.example` TLD, countries/ASNs are placeholders (`ZZ`, `AS645xx`), and the
"malware" signatures are fictional test names. Command lines are *detection samples only* — nothing in this project executes them.

To extend the data, edit `generate_dataset.py` and run `python manage.py regenerate-data`, then `python manage.py seed --reset`.
