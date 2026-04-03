import sqlite3
import yaml
import os

def get_config():
    with open("config.yaml", "r") as f:
        return yaml.safe_load(f)

def get_connection():
    config = get_config()
    db_path = config["database"]["path"]
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    return sqlite3.connect(db_path)

def init_db():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT NOT NULL,
            event_type  TEXT NOT NULL,
            source_ip   TEXT,
            username    TEXT,
            message     TEXT,
            severity    TEXT DEFAULT 'LOW',
            raw_line    TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT NOT NULL,
            rule_name   TEXT NOT NULL,
            description TEXT,
            source_ip   TEXT,
            username    TEXT,
            severity    TEXT NOT NULL,
            ioc_matched INTEGER DEFAULT 0
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS iocs (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ioc_type    TEXT NOT NULL,
            value       TEXT NOT NULL UNIQUE,
            source      TEXT,
            confidence  REAL DEFAULT 50.0,
            first_seen  TEXT,
            last_seen   TEXT,
            tags        TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS whitelist (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            value   TEXT NOT NULL UNIQUE,
            reason  TEXT
        )
    """)

    conn.commit()
    conn.close()
    print("[DB] Database initialised successfully.")

if __name__ == "__main__":
    init_db()