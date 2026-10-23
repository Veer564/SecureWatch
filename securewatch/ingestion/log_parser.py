import re
import sqlite3
from datetime import datetime
from securewatch.storage.db import get_connection

# Regex patterns for different log event types
PATTERNS = {
    "failed_login": re.compile(
        r"(\w+\s+\d+\s[\d:]+).*Failed password for (?:invalid user )?(\S+) from ([\d.]+)"
    ),
    "successful_login": re.compile(
        r"(\w+\s+\d+\s[\d:]+).*Accepted password for (\S+) from ([\d.]+)"
    ),
    "priv_esc": re.compile(
        r"(\w+\s+\d+\s[\d:]+).*sudo.*:\s+(\S+)\s+:.*COMMAND=(.*)"
    ),
}

def parse_line(line):
    """Parse a single log line. Returns a dict or None."""
    for event_type, pattern in PATTERNS.items():
        match = pattern.search(line)
        if match:
            groups = match.groups()
            base = {
                "timestamp": groups[0],
                "event_type": event_type,
                "raw_line": line.strip(),
                "severity": "LOW"
            }
            if event_type in ("failed_login", "successful_login"):
                base["username"] = groups[1]
                base["source_ip"] = groups[2]
            elif event_type == "priv_esc":
                base["username"] = groups[1]
                base["source_ip"] = None
                base["message"] = groups[2].strip()
                base["severity"] = "MEDIUM"
            return base
    return None

def parse_log_file(filepath):
    """Parse entire log file and store events in DB."""
    conn = get_connection()
    cursor = conn.cursor()

    parsed  = 0
    skipped = 0

    with open(filepath, "r") as f:
        for line in f:
            event = parse_line(line)
            if event:
                cursor.execute("""
                    INSERT INTO events
                        (timestamp, event_type, source_ip, username,
                         message, severity, raw_line)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    event.get("timestamp"),
                    event.get("event_type"),
                    event.get("source_ip"),
                    event.get("username"),
                    event.get("message"),
                    event.get("severity"),
                    event.get("raw_line"),
                ))
                parsed += 1
            else:
                skipped += 1

    conn.commit()
    conn.close()

    print(f"[Parser] Parsed {parsed} events, skipped {skipped} unrecognised lines.")
    return parsed

if __name__ == "__main__":
    from securewatch.storage.db import init_db
    init_db()
    count = parse_log_file("data/sample_logs/test_auth.log")
    print(f"[Parser] Total events stored: {count}")