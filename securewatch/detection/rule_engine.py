from securewatch.detection.rules.brute_force import check_brute_force
from securewatch.detection.rules.priv_esc    import check_priv_esc
from securewatch.detection.rules.after_hours import check_after_hours
from securewatch.detection.rules.ioc_match   import check_ioc_match
from securewatch.storage.db import get_connection

RULES = [
    check_brute_force,
    check_priv_esc,
    check_after_hours,
    check_ioc_match,
]

def run_all_rules():
    all_alerts = []
    for rule_fn in RULES:
        try:
            alerts = rule_fn()
            all_alerts.extend(alerts)
        except Exception as e:
            print(f"[RuleEngine] Error in {rule_fn.__name__}: {e}")
    return all_alerts

def save_alerts(alerts):
    if not alerts:
        return
    conn   = get_connection()
    cursor = conn.cursor()
    for alert in alerts:
        cursor.execute("""
            INSERT INTO alerts
                (timestamp, rule_name, description,
                 source_ip, username, severity)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            alert.get("timestamp"),
            alert.get("rule_name"),
            alert.get("description"),
            alert.get("source_ip"),
            alert.get("username"),
            alert.get("severity"),
        ))
    conn.commit()
    conn.close()

if __name__ == "__main__":
    alerts = run_all_rules()
    save_alerts(alerts)
    print(f"[RuleEngine] {len(alerts)} alerts generated and saved.")
    for a in alerts:
        print(f"  [{a['severity']}] {a['rule_name']} — {a['description']}")