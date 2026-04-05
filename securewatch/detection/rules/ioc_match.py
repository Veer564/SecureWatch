from securewatch.storage.db      import get_connection
from securewatch.intel.whitelist import is_whitelisted

def check_ioc_match():
    conn   = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT DISTINCT source_ip FROM events
        WHERE source_ip IS NOT NULL
    """)
    log_ips = [row[0] for row in cursor.fetchall()]

    alerts = []
    for ip in log_ips:
        if is_whitelisted(ip):
            continue

        cursor.execute("""
            SELECT source, confidence, last_seen, tags
            FROM iocs
            WHERE value = ? AND ioc_type = 'ip'
        """, (ip,))
        match = cursor.fetchone()

        if match:
            source, confidence, last_seen, tags = match
            severity = "CRITICAL" if confidence >= 80 else "HIGH"
            alerts.append({
                "rule_name":   "ioc_match",
                "severity":    severity,
                "source_ip":   ip,
                "username":    None,
                "description": f"Log IP {ip} matches known malicious IOC "
                               f"(confidence: {confidence}, source: {source}, "
                               f"malware: {tags})",
                "timestamp":   last_seen or "—",
            })

    conn.close()
    return alerts