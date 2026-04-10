import json
import uuid
import os
from datetime import datetime
from securewatch.storage.db import get_connection

def generate_stix_bundle():
    conn   = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT ioc_type, value, source, confidence, first_seen, last_seen, tags
        FROM iocs
        ORDER BY confidence DESC
    """)
    rows = cursor.fetchall()
    conn.close()

    if not rows:
        print("[STIX] No IOCs found in database.")
        return None

    bundle_id  = f"bundle--{uuid.uuid4()}"
    identity_id = f"identity--{uuid.uuid4()}"
    now        = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

    objects = []

    objects.append({
        "type":                "identity",
        "spec_version":        "2.1",
        "id":                  identity_id,
        "created":             now,
        "modified":            now,
        "name":                "SecureWatch",
        "identity_class":      "system",
        "description":         "SecureWatch Threat Detection Platform",
    })

    type_map = {
        "ip":     "ipv4-addr",
        "domain": "domain-name",
        "url":    "url",
        "hash":   "file",
    }

    for ioc_type, value, source, confidence, first_seen, last_seen, tags in rows:
        indicator_id = f"indicator--{uuid.uuid4()}"
        stix_type    = type_map.get(ioc_type, "ipv4-addr")

        if stix_type == "ipv4-addr":
            pattern = f"[ipv4-addr:value = '{value}']"
        elif stix_type == "domain-name":
            pattern = f"[domain-name:value = '{value}']"
        elif stix_type == "url":
            pattern = f"[url:value = '{value}']"
        else:
            pattern = f"[file:hashes.MD5 = '{value}']"

        valid_from = first_seen or now
        if valid_from and len(valid_from) == 10:
            valid_from = valid_from + "T00:00:00Z"

        objects.append({
            "type":             "indicator",
            "spec_version":     "2.1",
            "id":               indicator_id,
            "created":          now,
            "modified":         now,
            "name":             f"Malicious {ioc_type}: {value}",
            "description":      f"Source: {source} | Confidence: {confidence} | Tags: {tags}",
            "pattern":          pattern,
            "pattern_type":     "stix",
            "valid_from":       valid_from or now,
            "confidence":       int(min(confidence, 100)) if confidence else 50,
            "labels":           ["malicious-activity"],
            "created_by_ref":   identity_id,
        })

    bundle = {
        "type":         "bundle",
        "id":           bundle_id,
        "spec_version": "2.1",
        "objects":      objects,
    }

    os.makedirs("data/exports", exist_ok=True)
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    path      = f"data/exports/stix_bundle_{timestamp}.json"

    with open(path, "w") as f:
        json.dump(bundle, f, indent=2)

    print(f"[STIX] Bundle exported: {path}")
    print(f"[STIX] Total indicators: {len(objects) - 1}")
    return path

if __name__ == "__main__":
    from securewatch.storage.db import init_db
    init_db()
    generate_stix_bundle()