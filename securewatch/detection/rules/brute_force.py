import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)

from collections import defaultdict
from datetime import datetime
from functools import lru_cache
from securewatch.storage.db import get_connection
import yaml

def get_config():
    with open("config.yaml", "r") as f:
        return yaml.safe_load(f)

@lru_cache(maxsize=None)
def _parse_ts(ts):
    """Parse a log timestamp once. Returns a datetime, or None if it can't be parsed.

    Syslog lines have no year ("Oct 22 14:00:05"), so 2000 is appended: it is a leap
    year, so "Feb 29" parses, and only the relative order and gaps matter here.
    """
    ts = (ts or "").strip()
    for candidate in (ts, f"{ts} 2000"):
        try:
            return datetime.strptime(candidate, "%b %d %H:%M:%S %Y")
        except ValueError:
            continue
    return None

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

    # Parse every timestamp once and group by IP.
    ip_events = defaultdict(list)
    for ip, ts in rows:
        if not ip:
            continue
        parsed = _parse_ts(ts)
        if parsed is not None:
            ip_events[ip].append((parsed, ts))

    alerts = []
    for ip, events in ip_events.items():
        events.sort(key=lambda e: e[0])          # chronological (stable for equal times)
        n   = len(events)
        end = 0                                   # last event inside the window that starts at i

        # Two-pointer sliding window: 'end' only ever moves forward, so this is O(n)
        # per IP instead of re-scanning the rest of the list for every start point.
        for i in range(n):
            if end < i:
                end = i
            while end + 1 < n and (events[end + 1][0] - events[i][0]).total_seconds() <= window:
                end += 1

            count = end - i + 1
            if count >= threshold:
                span = (events[end][0] - events[i][0]).total_seconds()
                alerts.append({
                    "rule_name":   "brute_force",
                    "severity":    severity,
                    "source_ip":   ip,
                    "username":    None,
                    "description": f"{count} failed logins from {ip} in {span}s",
                    "timestamp":   events[i][1],
                })
                break                             # one alert per IP, as before

    return alerts