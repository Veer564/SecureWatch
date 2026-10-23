"""Tests for the brute-force rule.

These run in a temporary folder with their own config and database, so they never touch
your real data/securewatch.db.
"""
import time
from datetime import datetime, timedelta

import pytest
import yaml

from securewatch.detection.rules.brute_force import check_brute_force
from securewatch.storage.db import init_db, get_connection


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with open("config.yaml", "w") as f:
        yaml.safe_dump({
            "feeds": {"abuseipdb_key": "NOT_USED", "fetch_interval_hours": 6},
            "detection": {
                "brute_force": {"threshold": 5, "window_seconds": 60, "severity": "HIGH"},
                "priv_esc":    {"severity": "HIGH"},
                "after_hours": {"start_hour": 0, "end_hour": 5, "severity": "MEDIUM"},
            },
            "logs": {"path": "x.log", "test_path": "x.log"},
            "database": {"path": "data/test.db"},
        }, f)
    init_db()


def add_failures(ip, start, offsets_seconds):
    conn = get_connection()
    cur = conn.cursor()
    for off in offsets_seconds:
        ts = (start + timedelta(seconds=off)).strftime("%b %d %H:%M:%S")
        cur.execute("INSERT INTO events (timestamp, event_type, source_ip, username, message, severity, raw_line) "
                    "VALUES (?, 'failed_login', ?, 'root', NULL, 'LOW', '')", (ts, ip))
    conn.commit()
    conn.close()


START = datetime(2026, 10, 22, 14, 0, 0)


def test_alert_when_threshold_reached_inside_window():
    add_failures("198.51.100.10", START, [0, 6, 12, 18, 24, 30, 36, 42])
    alerts = check_brute_force()
    assert len(alerts) == 1
    assert alerts[0]["source_ip"] == "198.51.100.10"
    assert alerts[0]["severity"] == "HIGH"
    assert alerts[0]["description"].startswith("8 failed logins from 198.51.100.10 in 42.0s")


def test_no_alert_below_threshold():
    add_failures("198.51.100.20", START, [0, 12, 24, 36])           # only 4 failures
    assert check_brute_force() == []


def test_no_alert_when_failures_are_spread_out():
    add_failures("198.51.100.30", START, [i * 70 for i in range(10)])   # 70 s apart
    assert check_brute_force() == []


def test_window_boundary_is_inclusive():
    add_failures("198.51.100.40", START, [0, 15, 30, 45, 60])       # 5 failures spanning exactly 60 s
    assert len(check_brute_force()) == 1


def test_ips_are_counted_independently():
    add_failures("203.0.113.1", START, [0, 5, 10])                  # 3 + 3 would be 6, but different IPs
    add_failures("203.0.113.2", START, [2, 7, 12])
    assert check_brute_force() == []


def test_events_inserted_out_of_order_are_still_detected():
    add_failures("203.0.113.3", START, [30, 0, 24, 6, 18, 12])
    assert len(check_brute_force()) == 1


def test_late_burst_after_quiet_period_is_found():
    add_failures("203.0.113.4", START, [0, 200, 400] + [1000, 1005, 1010, 1015, 1020])
    alerts = check_brute_force()
    assert len(alerts) == 1
    assert alerts[0]["timestamp"] == (START + timedelta(seconds=1000)).strftime("%b %d %H:%M:%S")


def test_many_spread_out_failures_finish_quickly():
    # Regression test for the old quadratic scan: 3,000 scattered failures from one IP used to
    # take well over a minute. The linear version needs a fraction of a second.
    add_failures("198.51.100.77", START, [i * 70 for i in range(3000)])
    t0 = time.perf_counter()
    assert check_brute_force() == []
    assert time.perf_counter() - t0 < 5.0