from securewatch.storage.db import get_connection
import yaml

ALLOWED_SUDO_USERS = ["veer", "root", "admin"]

def get_config():
    with open("config.yaml", "r") as f:
        return yaml.safe_load(f)

def check_priv_esc():
    config   = get_config()
    severity = config["detection"]["priv_esc"]["severity"]

    conn   = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT timestamp, username, message FROM events
        WHERE event_type = 'priv_esc'
    """)
    rows = cursor.fetchall()
    conn.close()

    alerts = []
    for ts, username, command in rows:
        if username not in ALLOWED_SUDO_USERS:
            alerts.append({
                "rule_name":   "priv_esc",
                "severity":    severity,
                "source_ip":   None,
                "username":    username,
                "description": f"{username} ran sudo {command}",
                "timestamp":   ts,
            })

    return alerts