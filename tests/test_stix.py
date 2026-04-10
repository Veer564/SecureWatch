import json
import os
from securewatch.storage.db      import init_db, get_connection
from securewatch.intel.stix_export import generate_stix_bundle

def setup_test_ioc():
    init_db()
    conn   = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT OR IGNORE INTO iocs
            (ioc_type, value, source, confidence, first_seen, last_seen, tags)
        VALUES ('ip', '1.2.3.4', 'TestFeed', 90.0, '2024-01-01', '2024-01-01', 'test')
    """)
    conn.commit()
    conn.close()

def test_stix_bundle_created():
    setup_test_ioc()
    path = generate_stix_bundle()
    assert path is not None
    assert os.path.exists(path)

def test_stix_bundle_valid_structure():
    setup_test_ioc()
    path = generate_stix_bundle()
    with open(path) as f:
        bundle = json.load(f)
    assert bundle["type"]         == "bundle"
    assert bundle["spec_version"] == "2.1"
    assert len(bundle["objects"])  >= 2

def test_stix_bundle_has_indicators():
    setup_test_ioc()
    path = generate_stix_bundle()
    with open(path) as f:
        bundle = json.load(f)
    indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
    assert len(indicators) >= 1
    assert "pattern" in indicators[0]