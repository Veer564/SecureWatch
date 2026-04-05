from securewatch.storage.db import get_connection

DEFAULT_SAFE = [
    ("8.8.8.8",         "Google DNS"),
    ("8.8.4.4",         "Google DNS"),
    ("1.1.1.1",         "Cloudflare DNS"),
    ("1.0.0.1",         "Cloudflare DNS"),
    ("192.168.1.1",     "Local gateway"),
    ("127.0.0.1",       "Localhost"),
    ("0.0.0.0",         "Null route"),
]

def seed_whitelist():
    conn   = get_connection()
    cursor = conn.cursor()
    for value, reason in DEFAULT_SAFE:
        cursor.execute("""
            INSERT OR IGNORE INTO whitelist (value, reason)
            VALUES (?, ?)
        """, (value, reason))
    conn.commit()
    conn.close()
    print(f"[Whitelist] Seeded {len(DEFAULT_SAFE)} safe entries.")

def is_whitelisted(value):
    conn   = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM whitelist WHERE value = ?", (value,))
    result = cursor.fetchone()
    conn.close()
    return result is not None