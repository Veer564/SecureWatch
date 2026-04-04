from securewatch.storage.db import get_connection
from datetime import datetime
import yaml

def get_config():
    with open("config.yaml", "r") as f:
        return yaml.safe_load(f)

def check_after_hours():
    config     = get_config()
    start_hour = config["detection"]["after_hours"]["start_hour"]
    end_hour   = config["detection"]["after_hours"]["end_hour"]
    severity   = config["detection"]["after_hours"]["severity"]

    conn   = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT timestamp, username, source_ip FROM events
        WHERE event_type = 'successful_login'
    """)
    rows = cursor.fetchall()
    conn.close()

    alerts = []
    for ts, username, ip in rows:
        hour = _extract_hour(ts)
        if hour is not None and (hour >= start_hour and hour < end_hour):
            alerts.append({
                "rule_name":   "after_hours",
                "severity":    severity,
                "source_ip":   ip,
                "username":    username,
                "description": f"Login by {username} at "
                               f"{_format_hour(hour)} from {ip}",
                "timestamp":   ts,
            })

    return alerts

def _extract_hour(ts):
    for fmt in ("%b %d %H:%M:%S %Y", "%b %d %H:%M:%S"):
        try:
            return datetime.strptime(ts.strip(), fmt).hour
        except Exception:
            continue
    return None

def _format_hour(hour):
    suffix = "am" if hour < 12 else "pm"
    h      = hour if hour <= 12 else hour - 12
    return f"{h:02d}:00{suffix}"