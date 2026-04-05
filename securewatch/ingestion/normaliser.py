from securewatch.storage.db import get_connection

def store_iocs(iocs):
    if not iocs:
        print("[Normaliser] No IOCs to store.")
        return 0

    conn   = get_connection()
    cursor = conn.cursor()

    stored  = 0
    updated = 0

    for ioc in iocs:
        value = ioc.get("value", "").strip()
        if not value:
            continue

        cursor.execute("SELECT id, confidence FROM iocs WHERE value = ?", (value,))
        existing = cursor.fetchone()

        if existing:
            new_confidence = min(100, existing[1] + 5)
            cursor.execute("""
                UPDATE iocs SET confidence = ?, last_seen = ?, source = ?
                WHERE value = ?
            """, (
                new_confidence,
                ioc.get("last_seen", ""),
                ioc.get("source", ""),
                value,
            ))
            updated += 1
        else:
            cursor.execute("""
                INSERT INTO iocs
                    (ioc_type, value, source, confidence,
                     first_seen, last_seen, tags)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                ioc.get("ioc_type",   "ip"),
                value,
                ioc.get("source",     ""),
                ioc.get("confidence", 50.0),
                ioc.get("first_seen", ""),
                ioc.get("last_seen",  ""),
                ioc.get("tags",       ""),
            ))
            stored += 1

    conn.commit()
    conn.close()
    print(f"[Normaliser] Stored {stored} new IOCs, updated {updated} existing.")
    return stored + updated