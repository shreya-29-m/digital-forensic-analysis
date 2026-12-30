from datetime import datetime
import subprocess
import xml.etree.ElementTree as ET


IMPORTANT_EVENTS = {
    4624: "LOGIN SUCCESS",
    4625: "LOGIN FAILED",
    4672: "ADMIN PRIVILEGE",
    4728: "DOMAIN GROUP CHANGE",
    4732: "GROUP MEMBERSHIP CHANGE",
    1102: "LOG CLEARED",
    4719: "AUDIT POLICY CHANGED",
}

NOISE_USERS = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "DWM-1", "UMFD-0", "UMFD-1", "-", ""}


def _extract_fields_from_inserts(event_id, inserts):
    """Map StringInserts indices per Windows Event ID (each ID has its own schema)."""
    user = "UNKNOWN"
    ip = "UNKNOWN"

    if not inserts:
        return user, ip

    def get(idx):
        return inserts[idx] if len(inserts) > idx and inserts[idx] else "UNKNOWN"

    if event_id == 4624:
        user = get(5)
        ip = get(18)
    elif event_id == 4625:
        user = get(5)
        ip = get(19)
    elif event_id in (4672, 1102, 4719):
        user = get(1)
    elif event_id in (4728, 4732):
        user = get(0)
        if user == "UNKNOWN":
            user = get(6)

    return user, ip


def _normalize_ip(ip):
    if ip in ("127.0.0.1", "::1"):
        return "LOCAL"
    if ip in ("-", "", None):
        return "UNKNOWN"
    return ip


def extract_windows_logs(start_date=None, end_date=None):
    try:
        import win32evtlog

        print("Scanning Windows Security Logs...\n")
        server = "localhost"
        logtype = "Security"
        hand = win32evtlog.OpenEventLog(server, logtype)
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        logs = []
        events = win32evtlog.ReadEventLog(hand, flags, 0)

        while events:
            for event in events:
                event_id = event.EventID & 0xFFFF
                if event_id not in IMPORTANT_EVENTS:
                    continue

                log_time = event.TimeGenerated
                if start_date and log_time < start_date:
                    continue
                if end_date and log_time > end_date:
                    continue

                user, ip = _extract_fields_from_inserts(event_id, event.StringInserts)
                if user in NOISE_USERS:
                    continue

                ip = _normalize_ip(ip)
                event_type = IMPORTANT_EVENTS[event_id]

                if logs and logs[-1]["time"] == log_time and logs[-1]["event"] == event_type and logs[-1]["user"] == user:
                    continue

                logs.append({
                    "time": log_time,
                    "event": event_type,
                    "user": user,
                    "ip": ip,
                    "id": event_id,
                })

            events = win32evtlog.ReadEventLog(hand, flags, 0)

        return logs

    except ImportError:
        print("win32evtlog not available — using wevtutil fallback...\n")
        return extract_logs_subprocess(start_date, end_date)
    except Exception as e:
        print(f"Error reading logs via win32evtlog ({e}) — trying wevtutil fallback...\n")
        return extract_logs_subprocess(start_date, end_date)


def extract_logs_subprocess(start_date=None, end_date=None):
    """Fallback using wevtutil XML output so User and IP fields are preserved."""
    print("Scanning Windows Security Logs via wevtutil...\n")
    logs = []
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

    try:
        cmd = ["wevtutil", "qe", "Security", "/f:xml", "/rd:true", "/c:200"]
        result = subprocess.run(cmd, capture_output=True, text=True, errors="ignore")

        if result.returncode != 0:
            err = (result.stderr or "").strip()
            print(f"wevtutil failed (run as Administrator for Security logs): {err}")
            return logs

        wrapped_xml = f"<Events>{result.stdout}</Events>"
        root = ET.fromstring(wrapped_xml)

        for ev in root.findall("e:Event", ns):
            eid_node = ev.find(".//e:System/e:EventID", ns)
            time_node = ev.find(".//e:System/e:TimeCreated", ns)
            if eid_node is None or time_node is None:
                continue

            event_id = int(eid_node.text)
            if event_id not in IMPORTANT_EVENTS:
                continue

            time_str = time_node.attrib.get("SystemTime", "")[:19]
            log_time = datetime.strptime(time_str, "%Y-%m-%dT%H:%M:%S")

            if start_date and log_time < start_date:
                continue
            if end_date and log_time > end_date:
                continue

            data_map = {}
            for data in ev.findall(".//e:EventData/e:Data", ns):
                name = data.attrib.get("Name")
                if name:
                    data_map[name] = (data.text or "").strip()

            user = (
                data_map.get("TargetUserName")
                or data_map.get("SubjectUserName")
                or data_map.get("MemberName")
                or "UNKNOWN"
            )
            ip = _normalize_ip(data_map.get("IpAddress", "UNKNOWN"))

            if user in NOISE_USERS:
                continue

            logs.append({
                "time": log_time,
                "event": IMPORTANT_EVENTS[event_id],
                "user": user,
                "ip": ip,
                "id": event_id,
            })

    except Exception as e:
        print(f"Error reading logs via wevtutil: {e}")

    return logs
