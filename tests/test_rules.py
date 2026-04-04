from securewatch.detection.rules.brute_force import check_brute_force
from securewatch.detection.rules.priv_esc    import check_priv_esc
from securewatch.detection.rules.after_hours import check_after_hours
from securewatch.storage.db  import init_db, get_connection
from securewatch.ingestion.log_parser import parse_log_file
import os
import pytest

TEST_LOG = "data/sample_logs/test_auth.log"

@pytest.fixture(autouse=True)
def setup_db():
    init_db()
    conn   = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM events")
    cursor.execute("DELETE FROM alerts")
    conn.commit()
    conn.close()
    if os.path.exists(TEST_LOG):
        parse_log_file(TEST_LOG)

def test_brute_force_detected():
    alerts = check_brute_force()
    assert len(alerts) >= 1
    assert alerts[0]["rule_name"] == "brute_force"
    assert alerts[0]["severity"]  == "HIGH"

def test_priv_esc_detected():
    alerts = check_priv_esc()
    assert len(alerts) >= 1
    assert alerts[0]["rule_name"] == "priv_esc"
    assert alerts[0]["username"]  == "guest"

def test_after_hours_detected():
    alerts = check_after_hours()
    assert len(alerts) >= 1
    assert alerts[0]["rule_name"] == "after_hours"
    assert alerts[0]["severity"]  == "MEDIUM"