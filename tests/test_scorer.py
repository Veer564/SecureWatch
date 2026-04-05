from securewatch.intel.scorer import apply_recency_decay, boost_multi_source

def test_recency_decay_old_ioc():
    iocs = [{
        "value":      "1.2.3.4",
        "confidence": 80.0,
        "last_seen":  "2023-01-01",
    }]
    result = apply_recency_decay(iocs)
    assert result[0]["confidence"] < 80.0

def test_recency_decay_recent_ioc():
    from datetime import datetime, timedelta
    recent = (datetime.today() - timedelta(days=2)).strftime("%Y-%m-%d")
    iocs = [{
        "value":      "1.2.3.4",
        "confidence": 80.0,
        "last_seen":  recent,
    }]
    result = apply_recency_decay(iocs)
    assert result[0]["confidence"] >= 80.0

def test_multi_source_boost():
    iocs = [
        {"value": "1.2.3.4", "confidence": 70.0, "last_seen": ""},
        {"value": "1.2.3.4", "confidence": 70.0, "last_seen": ""},
    ]
    result = boost_multi_source(iocs)
    assert result[0]["confidence"] > 70.0