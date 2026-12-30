import html
import json
from collections import defaultdict
from datetime import datetime, timedelta


PRIV_EVENTS = ("ADMIN PRIVILEGE", "GROUP MEMBERSHIP CHANGE", "DOMAIN GROUP CHANGE")
DEFAULT_FAIL_THRESHOLD = 5
DEFAULT_WINDOW_MINUTES = 10

MITRE_MAP = {
    "BRUTE FORCE": ("T1110", "Brute Force"),
    "LOGIN SUCCESS": ("T1078", "Valid Accounts"),
    "ADMIN PRIVILEGE": ("T1078", "Valid Accounts (Privileged Logon)"),
    "GROUP MEMBERSHIP CHANGE": ("T1098", "Account Manipulation"),
    "DOMAIN GROUP CHANGE": ("T1098", "Account Manipulation"),
    "LOG CLEARED": ("T1070.001", "Indicator Removal: Clear Windows Event Logs"),
    "AUDIT POLICY CHANGED": ("T1562.002", "Impair Defenses: Disable Windows Event Logging"),
}


def _format_time(value, full=False):
    if hasattr(value, "strftime"):
        return value.strftime("%Y-%m-%d %H:%M:%S" if full else "%H:%M:%S")
    return str(value)


def _escape(value):
    return html.escape(str(value), quote=True)


def _analyze_events(logs, fail_threshold=DEFAULT_FAIL_THRESHOLD, window_minutes=DEFAULT_WINDOW_MINUTES):
    """
    Core rule-based correlation logic shared by console output, HTML, and JSON reports.

    Rules:
    - Brute Force (T1110): >= fail_threshold LOGIN FAILED events from the same IP within window_minutes.
    - Suspicious Login (T1078): LOGIN SUCCESS from an IP that had >= fail_threshold failures
      in the preceding window_minutes (order and time proximity both checked).
    - Privilege Escalation (T1078 / T1098): 4672 / 4732 / 4728 occurring for a user/IP involved
      in a suspicious login.
    - Anti-Forensics (T1070.001 / T1562.002): Event 1102 or Event 4719.
    """
    sorted_logs = sorted(logs, key=lambda x: x["time"])
    window = timedelta(minutes=window_minutes)

    ip_fail_times = defaultdict(list)
    brute_force_ips = {}
    compromised_ips = set()
    compromised_users = set()
    priv_escalations = []
    anti_forensics = []

    for log in sorted_logs:
        event = log.get("event", "UNKNOWN")
        ip = log.get("ip", "UNKNOWN")
        user = log.get("user", "UNKNOWN")
        t = log["time"]

        if event == "LOGIN FAILED":
            ip_fail_times[ip].append(t)
            recent_fails = [ft for ft in ip_fail_times[ip] if t - ft <= window]
            ip_fail_times[ip] = recent_fails
            if len(recent_fails) >= fail_threshold:
                brute_force_ips[ip] = max(brute_force_ips.get(ip, 0), len(recent_fails))

        elif event == "LOGIN SUCCESS":
            recent_fails = [ft for ft in ip_fail_times[ip] if 0 <= (t - ft).total_seconds() <= window.total_seconds()]
            if len(recent_fails) >= fail_threshold:
                compromised_ips.add(ip)
                if user != "UNKNOWN":
                    compromised_users.add(user)

        elif event in PRIV_EVENTS:
            if ip in compromised_ips or user in compromised_users:
                priv_escalations.append(log)

        elif event in ("LOG CLEARED", "AUDIT POLICY CHANGED"):
            anti_forensics.append(log)

    findings = []

    for ip, count in brute_force_ips.items():
        mitre_id, mitre_name = MITRE_MAP["BRUTE FORCE"]
        findings.append({
            "severity": "WARNING",
            "title": f"Possible Brute Force Attack from {ip}",
            "mitre_id": mitre_id,
            "mitre_name": mitre_name,
            "description": f"{count} failed login attempts within {window_minutes} minute(s).",
            "ip": ip,
        })

    for ip in compromised_ips:
        mitre_id, mitre_name = MITRE_MAP["LOGIN SUCCESS"]
        findings.append({
            "severity": "HIGH",
            "title": f"Suspicious Login After Failures from {ip}",
            "mitre_id": mitre_id,
            "mitre_name": mitre_name,
            "description": f"Failed logins followed by a successful login within {window_minutes} minute(s).",
            "ip": ip,
        })

    for log in priv_escalations:
        event = log.get("event", "UNKNOWN")
        mitre_id, mitre_name = MITRE_MAP.get(event, ("T1078", "Valid Accounts"))
        findings.append({
            "severity": "HIGH",
            "title": f"Possible Privilege Escalation — {event} (ID {log.get('id', '')})",
            "mitre_id": mitre_id,
            "mitre_name": mitre_name,
            "description": f"User {log.get('user', 'UNKNOWN')} from {log.get('ip', 'UNKNOWN')} at {_format_time(log['time'], full=True)}.",
            "ip": log.get("ip", "UNKNOWN"),
            "user": log.get("user", "UNKNOWN"),
        })

    for log in anti_forensics:
        event = log.get("event", "UNKNOWN")
        mitre_id, mitre_name = MITRE_MAP.get(event, ("T1070", "Indicator Removal"))
        severity = "CRITICAL" if event == "LOG CLEARED" else "HIGH"
        desc = (
            f"Security log cleared by {log.get('user', 'UNKNOWN')} at {_format_time(log['time'], full=True)}."
            if event == "LOG CLEARED"
            else f"Audit policy changed by {log.get('user', 'UNKNOWN')} at {_format_time(log['time'], full=True)}."
        )
        findings.append({
            "severity": severity,
            "title": f"Anti-Forensic Event: {event}",
            "mitre_id": mitre_id,
            "mitre_name": mitre_name,
            "description": desc,
            "user": log.get("user", "UNKNOWN"),
        })

    return {
        "sorted_logs": sorted_logs,
        "brute_force_ips": brute_force_ips,
        "compromised_ips": compromised_ips,
        "compromised_users": compromised_users,
        "priv_escalations": priv_escalations,
        "anti_forensics": anti_forensics,
        "findings": findings,
    }


def _compute_threat_status(analysis, tampered=False):
    brute_force_ips = analysis["brute_force_ips"]
    compromised_ips = analysis["compromised_ips"]
    priv_escalations = analysis["priv_escalations"]
    anti_forensics = analysis["anti_forensics"]

    labels = []
    if brute_force_ips:
        labels.append("brute force")
    if compromised_ips:
        labels.append("possible account compromise")
    if priv_escalations:
        labels.append("privilege escalation")
    if anti_forensics:
        labels.append("anti-forensics / log tampering event")

    if compromised_ips or priv_escalations or anti_forensics or tampered:
        status = "CRITICAL"
        message = "Potential attack detected: " + ", ".join(labels or ["log tampering"])
        summary = "Correlated events indicate suspicious post-failure access or tampering activity."
    elif brute_force_ips:
        status = "WARNING"
        message = "Brute-force login attempts detected (no subsequent compromise confirmed)"
        summary = "Repeated failed logins occurred within a short time window from the same IP."
    else:
        status = "SAFE"
        message = "No major suspicious activity detected"
        summary = "System logs appear normal."

    if tampered:
        message += " | Log integrity check failed — attacker may have modified log files"

    return status, message, summary


def _pick_attacker_ip(analysis):
    brute_force_ips = analysis["brute_force_ips"]
    if brute_force_ips:
        return max(brute_force_ips, key=brute_force_ips.get)
    fail_counts = defaultdict(int)
    for log in analysis["sorted_logs"]:
        if log.get("event") == "LOGIN FAILED":
            fail_counts[log.get("ip", "UNKNOWN")] += 1
    return max(fail_counts, key=fail_counts.get) if fail_counts else "NONE DETECTED"


def export_json_report(logs, output_path="forensic_report.json", integrity_results=None, tampered=False):
    """Export structured analysis results and timeline to JSON."""
    analysis = _analyze_events(logs)
    status, message, summary = _compute_threat_status(analysis, tampered=tampered)
    attacker_ip = _pick_attacker_ip(analysis)

    payload = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "threat_level": status,
        "message": message,
        "summary": summary,
        "suspected_ip": attacker_ip,
        "tampered": tampered,
        "findings": analysis["findings"],
        "events": [
            {
                "time": _format_time(log["time"], full=True),
                "event": log.get("event", "UNKNOWN"),
                "event_id": log.get("id", ""),
                "user": log.get("user", "UNKNOWN"),
                "ip": log.get("ip", "UNKNOWN"),
                "detail": log.get("detail", ""),
            }
            for log in analysis["sorted_logs"]
        ],
        "integrity_results": integrity_results or [],
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    print(f"JSON report exported: {output_path}")


def generate_html_report(logs, integrity_results=None, tampered=False, output_path="forensic_report.html"):
    """
    Generates an interactive HTML forensic report with MITRE ATT&CK tags
    and XSS-safe escaping.
    """
    if integrity_results is None:
        integrity_results = []

    analysis = _analyze_events(logs)
    sorted_logs = analysis["sorted_logs"]
    findings = analysis["findings"]
    all_priv_events = [log for log in sorted_logs if log.get("event") in PRIV_EVENTS]

    attacker_ip = _pick_attacker_ip(analysis)
    status, message, summary = _compute_threat_status(analysis, tampered=tampered)
    status_class = {"CRITICAL": "critical", "WARNING": "warning", "SAFE": "safe"}[status]

    # ===== BUILD HTML =====
    html_content = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Forensic Report</title>
  <style>
    body {{
      background-color: #0d1117;
      color: #c9d1d9;
      font-family: Consolas, monospace;
      padding: 20px;
    }}
    h1  {{ text-align: center; color: #58a6ff; }}
    h2  {{ color: #58a6ff; }}
    .card {{
      background: #161b22;
      padding: 15px;
      margin: 20px 0;
      border-radius: 10px;
      border: 1px solid #30363d;
    }}
    .safe     {{ color: #3fb950; }}
    .critical {{ color: #f85149; }}
    .high     {{ color: #f0883e; }}
    .warning  {{ color: #d29922; }}
    .ok       {{ color: #3fb950; }}
    .badge {{
      display: inline-block;
      padding: 2px 6px;
      border-radius: 4px;
      background: #21262d;
      border: 1px solid #30363d;
      color: #58a6ff;
      font-size: 12px;
    }}
    button {{
      background: #21262d;
      color: #58a6ff;
      border: none;
      padding: 8px 12px;
      cursor: pointer;
      margin-top: 10px;
      border-radius: 4px;
    }}
    .dropdown {{
      display: none;
      margin-top: 10px;
      padding: 10px;
      background: #0d1117;
      border-left: 3px solid #58a6ff;
    }}
    table  {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
    th, td {{ padding: 10px; border-bottom: 1px solid #30363d; text-align: left; }}
    th     {{ color: #58a6ff; }}
    .tampered {{ color: #f85149; font-weight: bold; }}
    .deleted  {{ color: #f85149; font-weight: bold; }}
    .intact   {{ color: #3fb950; }}
    .new-file {{ color: #d29922; }}
  </style>
  <script>
    function toggle(id) {{
      var x = document.getElementById(id);
      x.style.display = (x.style.display === "block") ? "none" : "block";
    }}
  </script>
</head>
<body>

<h1>DIGITAL FORENSIC REPORT</h1>
<p style="text-align:center; color:#8b949e;">Generated: {timestamp}</p>

<div style="text-align:center; font-size:24px; margin:10px 0;">
  <span class="{status_class}">THREAT LEVEL: {status}</span>
</div>

<!-- SYSTEM STATUS -->
<div class="card">
  <h2>SYSTEM STATUS</h2>
  <p class="{status_class}">{status}</p>
  <p>{message}</p>
  <button onclick="toggle('status_explain')">Explain</button>
  <div id="status_explain" class="dropdown">
    SAFE means no suspicious behaviour was detected.<br>
    WARNING indicates repeated failed logins (brute force) without confirmed compromise.<br>
    CRITICAL indicates a likely breach, privilege escalation, or log tampering.
  </div>
</div>

<!-- ATTACK SUMMARY -->
<div class="card">
  <h2>ATTACK SUMMARY</h2>
  <p>{summary}</p>
  <button onclick="toggle('summary_explain')">Explain</button>
  <div id="summary_explain" class="dropdown">
    This summarises brute force attempts (within a {window}-minute window), suspicious
    logins after failures, privilege escalation events, and anti-forensic events (1102 / 4719).
  </div>
</div>

<!-- ATTACKER INFO -->
<div class="card">
  <h2>ATTACKER INFO</h2>
  <p><b>Suspected IP:</b> <span class="{attacker_class}">{attacker_ip}</span></p>
  <button onclick="toggle('attacker_explain')">Explain</button>
  <div id="attacker_explain" class="dropdown">
    This IP address had the highest count of failed login attempts. Repeated failures
    within a short time window followed by a successful login is a classic brute-force pattern.
  </div>
</div>
""".format(
        timestamp=_escape(datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        status_class=status_class,
        status=_escape(status),
        message=_escape(message),
        summary=_escape(summary),
        window=DEFAULT_WINDOW_MINUTES,
        attacker_class="critical" if attacker_ip != "NONE DETECTED" else "safe",
        attacker_ip=_escape(attacker_ip),
    )

    # ===== MITRE ATT&CK FINDINGS =====
    if findings:
        html_content += """
<!-- MITRE ATT&CK FINDINGS -->
<div class="card">
  <h2>MITRE ATT&amp;CK FINDINGS</h2>
  <table>
    <tr><th>Severity</th><th>MITRE ID</th><th>Technique</th><th>Finding</th><th>Detail</th></tr>
"""
        for f in findings:
            sev_class = f["severity"].lower()
            html_content += """
    <tr>
      <td class="{sev_class}">{severity}</td>
      <td><span class="badge">{mitre_id}</span></td>
      <td>{mitre_name}</td>
      <td>{title}</td>
      <td style="font-size:11px;">{description}</td>
    </tr>
""".format(
                sev_class=_escape(sev_class),
                severity=_escape(f["severity"]),
                mitre_id=_escape(f["mitre_id"]),
                mitre_name=_escape(f["mitre_name"]),
                title=_escape(f["title"]),
                description=_escape(f["description"]),
            )
        html_content += "</table></div>\n"

    # ===== PRIVILEGE ESCALATION SECTION =====
    if all_priv_events:
        html_content += """
<!-- PRIVILEGE ESCALATION -->
<div class="card">
  <h2>PRIVILEGE ESCALATION EVENTS</h2>
  <p class="critical">
    {count} privilege escalation event(s) detected.
  </p>
  <button onclick="toggle('priv_explain')">Explain</button>
  <div id="priv_explain" class="dropdown">
    <b>Event 4672</b> — Special privileges (SeDebugPrivilege etc.) assigned at logon.<br>
    <b>Event 4732</b> — User added to local Administrators group.<br>
    <b>Event 4728</b> — User added to Domain Admins (full domain takeover).<br><br>
    Seeing these events after a suspicious login is a strong indicator of privilege escalation.
  </div>
  <table>
    <tr><th>Time</th><th>Event</th><th>User</th><th>IP</th><th>Event ID</th><th>Detail</th></tr>
""".format(count=len(all_priv_events))

        for log in all_priv_events:
            html_content += """
    <tr>
      <td>{time}</td>
      <td class="critical">{event}</td>
      <td>{user}</td>
      <td>{ip}</td>
      <td>{eid}</td>
      <td style="font-size:11px;">{detail}</td>
    </tr>
""".format(
                time=_escape(_format_time(log["time"], full=True)),
                event=_escape(log.get("event", "UNKNOWN")),
                user=_escape(log.get("user", "UNKNOWN")),
                ip=_escape(log.get("ip", "UNKNOWN")),
                eid=_escape(log.get("id", "")),
                detail=_escape(log.get("detail", "")),
            )

        html_content += "</table></div>\n"

    # ===== LOG INTEGRITY SECTION =====
    if integrity_results:
        html_content += """
<!-- LOG INTEGRITY -->
<div class="card">
  <h2>LOG INTEGRITY</h2>
  <table>
    <tr><th>Path</th><th>Status</th><th>Note</th></tr>
"""
        for item in integrity_results:
            item_status = str(item.get("status", "UNKNOWN")).lower()
            html_content += """
    <tr>
      <td>{path}</td>
      <td class="{css}">{status}</td>
      <td>{note}</td>
    </tr>
""".format(
                path=_escape(item.get("path", "")),
                css=_escape(item_status),
                status=_escape(item.get("status", "")),
                note=_escape(item.get("note", "")),
            )
        html_content += "</table></div>\n"

    # ===== FULL EVIDENCE TABLE =====
    html_content += """
<!-- EVIDENCE TABLE -->
<div class="card">
  <h2>FULL EVIDENCE TABLE</h2>
  <table>
    <tr><th>User</th><th>IP</th><th>Event</th><th>Event ID</th><th>Time</th><th>Detail</th></tr>
"""
    for log in sorted_logs:
        html_content += """
    <tr>
      <td>{user}</td>
      <td>{ip}</td>
      <td>{event}</td>
      <td>{eid}</td>
      <td>{time}</td>
      <td style="font-size:11px;">{detail}</td>
    </tr>
""".format(
            user=_escape(log.get("user", "UNKNOWN")),
            ip=_escape(log.get("ip", "UNKNOWN")),
            event=_escape(log.get("event", "UNKNOWN")),
            eid=_escape(log.get("id", "")),
            time=_escape(_format_time(log["time"], full=True)),
            detail=_escape(log.get("detail", "")),
        )

    html_content += """
  </table>
</div>

</body>
</html>
"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    print(f"Forensic report generated: {output_path}")


def generate_timeline(logs):
    print("\n===== FORENSIC EVENT TIMELINE =====\n")

    sorted_logs = sorted(logs, key=lambda x: x["time"])

    last_user = "UNKNOWN"
    last_ip = "UNKNOWN"

    for log in sorted_logs:
        event_type = log.get("event", "UNKNOWN")
        user = log.get("user", "UNKNOWN")
        ip = log.get("ip", "UNKNOWN")

        if event_type == "LOGIN SUCCESS" and user != "UNKNOWN":
            last_user = user
            last_ip = ip

        # Windows Event 4672 does not always carry a source IP; correlate with last logon
        if event_type == "ADMIN PRIVILEGE":
            if user == "UNKNOWN":
                log["user"] = last_user
            if ip == "UNKNOWN":
                log["ip"] = last_ip

        print("{time} | {event} | User: {user} | IP: {ip}".format(
            time=_format_time(log["time"], full=True),
            event=event_type,
            user=log.get("user", "UNKNOWN"),
            ip=log.get("ip", "UNKNOWN"),
        ))

    return sorted_logs


def detect_threats(logs):
    return sum(1 for log in logs if log.get("id") == 4625)


def detect_attack_patterns(logs, fail_threshold=DEFAULT_FAIL_THRESHOLD, window_minutes=DEFAULT_WINDOW_MINUTES):
    print("\n===== ATTACK PATTERN ANALYSIS =====")

    analysis = _analyze_events(logs, fail_threshold=fail_threshold, window_minutes=window_minutes)
    findings = analysis["findings"]
    compromised_ips = analysis["compromised_ips"]
    priv_escalations = analysis["priv_escalations"]

    if not findings:
        print("No suspicious activity detected")
        return False

    for f in findings:
        print(f"[{f['severity']}] [{f['mitre_id']}] {f['title']}")
        print(f"  {f['description']}")

    for ip in compromised_ips:
        if any(log.get("ip") == ip for log in priv_escalations):
            print(f"\n[CRITICAL] Attack Chain Detected from {ip}")
            print("  Brute Force (T1110) -> Account Compromise (T1078) -> Privilege Escalation (T1078/T1098)")

    return True


def reconstruct_attack(logs):
    print("\n===== ATTACK RECONSTRUCTION =====")

    relevant_events = {
        "LOGIN FAILED": lambda l: f"Failed login attempt from {l.get('ip', 'UNKNOWN')} (User: {l.get('user', 'UNKNOWN')})",
        "LOGIN SUCCESS": lambda l: f"Successful login from {l.get('ip', 'UNKNOWN')} (User: {l.get('user', 'UNKNOWN')})",
        "ADMIN PRIVILEGE": lambda l: f"Privilege escalation (4672 / T1078) for {l.get('user', 'UNKNOWN')} from {l.get('ip', 'UNKNOWN')}",
        "GROUP MEMBERSHIP CHANGE": lambda l: f"Local group change (4732 / T1098) for {l.get('user', 'UNKNOWN')} from {l.get('ip', 'UNKNOWN')}",
        "DOMAIN GROUP CHANGE": lambda l: f"Domain group change (4728 / T1098) for {l.get('user', 'UNKNOWN')} from {l.get('ip', 'UNKNOWN')}",
        "LOG CLEARED": lambda l: f"Security log cleared (1102 / T1070.001) by {l.get('user', 'UNKNOWN')}",
        "AUDIT POLICY CHANGED": lambda l: f"Audit policy changed (4719 / T1562.002) by {l.get('user', 'UNKNOWN')}",
    }

    attack_steps = []
    for log in sorted(logs, key=lambda x: x["time"]):
        formatter = relevant_events.get(log.get("event"))
        if formatter:
            attack_steps.append((log["time"], formatter(log)))

    for time_val, desc in attack_steps:
        print("{time} -> {desc}".format(time=_format_time(time_val, full=True), desc=desc))


def generate_evidence_table(logs):
    print("\n===== FORENSIC EVIDENCE =====\n")
    print(f"{'USER':<12} {'IP':<16} {'EVENT':<24} {'ID':<6} {'TIME'}")
    print("-" * 78)

    for log in sorted(logs, key=lambda x: x["time"]):
        time_str = _format_time(log["time"])
        user = str(log.get("user", "UNKNOWN"))
        ip = str(log.get("ip", "UNKNOWN"))
        event = str(log.get("event", "UNKNOWN"))
        eid = str(log.get("id", ""))

        print(f"{user:<12} {ip:<16} {event:<24} {eid:<6} {time_str}")
