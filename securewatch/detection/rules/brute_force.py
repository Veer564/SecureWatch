import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)

from datetime import datetime, timedelta
from securewatch.storage.db import get_connection
import yaml

def get_config():
    with open("config.yaml", "r") as f:
        return yaml.safe_load(f)

def check_brute_force():
    config = get_config()
    threshold = config["detection"]["brute_force"]["threshold"]
    window    = config["detection"]["brute_force"]["window_seconds"]
    severity  = config["detection"]["brute_force"]["severity"]

    conn   = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT source_ip, timestamp FROM events
        WHERE event_type = 'failed_login'
        ORDER BY source_ip, timestamp
    """)
    rows = cursor.fetchall()
    conn.close()

    from collections import defaultdict
    ip_times = defaultdict(list)
    for ip, ts in rows:
        if ip:
            ip_times[ip].append(ts)

    alerts = []
    for ip, times in ip_times.items():
        for i in range(len(times)):
            window_hits = [
                t for t in times[i:]
                if _seconds_between(times[i], t) <= window
            ]
            if len(window_hits) >= threshold:
                alerts.append({
                    "rule_name":   "brute_force",
                    "severity":    severity,
                    "source_ip":   ip,
                    "username":    None,
                    "description": f"{len(window_hits)} failed logins from "
                                   f"{ip} in {_seconds_between(times[i], window_hits[-1])}s",
                    "timestamp":   times[i],
                })
                break

    return alerts

def _seconds_between(ts1, ts2):
    for fmt in ("%b %d %H:%M:%S %Y", "%b %d %H:%M:%S"):
        try:
            t1 = datetime.strptime(ts1.strip(), fmt)
            t2 = datetime.strptime(ts2.strip(), fmt)
            return abs((t2 - t1).total_seconds())
        except Exception:
            continue
    return 0