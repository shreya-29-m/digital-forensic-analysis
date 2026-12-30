# 🔐 Digital Forensic Analysis Tool

A Python CLI tool that analyzes Windows Security Event Logs to detect brute-force login attempts, suspicious post-failure logins, privilege escalation, and anti-forensic activity—mapping findings to **MITRE ATT&CK** and exporting **HTML** and **JSON** forensic reports.

---

## 🎯 Why This Project?

Raw Windows Security logs contain thousands of noisy entries. This project extracts security-relevant Event IDs, applies time-window and order-aware correlation rules, and turns the results into a readable, XSS-safe forensic report.

---

## ⚡ Features

- **Demo mode** with a simulated attack chain (`attack_simulator.py`)
- **Live mode** reading Windows Security Event Logs via `win32evtlog`, falling back to XML-based `wevtutil` parsing
- **CLI flags (`argparse`)** for scripted runs, plus interactive prompts when run without flags
- **MITRE ATT&CK mapping** on every finding in console, HTML, and JSON output
- **Time-windowed brute-force detection** (5+ failures within 10 minutes)
- **Order-aware compromise detection** (successful login *after* recent failures)
- **XSS-safe HTML report** using `html.escape()` on all dynamic log fields
- **Structured JSON export** (`--json`) for downstream analysis

---

## 🛡 Event IDs & MITRE ATT&CK Mapping

| Event ID | Event | MITRE ATT&CK | Description |
| :--- | :--- | :--- | :--- |
| `4625` | Failed logon | `T1110` — Brute Force | Repeated failures from one IP within a 10-minute window |
| `4624` | Successful logon | `T1078` — Valid Accounts | Success following recent failed attempts |
| `4672` | Special privileges assigned | `T1078` — Valid Accounts | Elevated token rights on logon |
| `4732` | Local group change | `T1098` — Account Manipulation | User added to local Administrators group |
| `4728` | Global group change | `T1098` — Account Manipulation | User added to Domain Admins group |
| `1102` | Security log cleared | `T1070.001` — Clear Windows Event Logs | Post-breach cover-up |
| `4719` | Audit policy changed | `T1562.002` — Disable Windows Event Logging | Logging potentially disabled |

---

## 🚀 How to Run

**Interactive mode:**
```bash
python main.py
```

**CLI mode:**
```bash
# Run simulated attack and export both HTML and JSON
python main.py --mode demo --output forensic_report.html --json forensic_report.json

# Run on live Windows Security logs (requires Administrator privileges)
python main.py --mode live --start 2026-03-01 --end 2026-03-31
```

---

## ⚠️ Known Limitations / Future Work

- Live mode requires Windows and Administrator privileges to read the Security log.
- Does not yet parse exported offline `.evtx` forensic images (preferred in real DFIR investigations).
- Detection rules are defined in Python rather than external YAML / Sigma rules.
- Evaluated against simulated data (`attack_simulator.py`) rather than public `.evtx` attack datasets.

---

## 👩‍💻 Author

Shreya
