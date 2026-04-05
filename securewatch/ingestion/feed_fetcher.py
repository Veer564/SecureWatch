import requests
import yaml

def get_config():
    with open("config.yaml", "r") as f:
        return yaml.safe_load(f)

def fetch_abuseipdb(limit=500):
    config  = get_config()
    api_key = config["feeds"]["abuseipdb_key"]

    print("[AbuseIPDB] Fetching malicious IPs...")

    url     = "https://api.abuseipdb.com/api/v2/blacklist"
    headers = {
        "Key":    api_key,
        "Accept": "application/json",
    }
    params = {
        "confidenceMinimum": 90,
        "limit":             limit,
    }

    try:
        response = requests.get(url, headers=headers, params=params, timeout=15)
        response.raise_for_status()
        data = response.json()
        iocs = []
        for entry in data.get("data", []):
            iocs.append({
                "ioc_type":   "ip",
                "value":      entry.get("ipAddress"),
                "source":     "AbuseIPDB",
                "confidence": float(entry.get("abuseConfidenceScore", 50)),
                "last_seen":  entry.get("lastReportedAt", "")[:10],
                "first_seen": entry.get("lastReportedAt", "")[:10],
                "tags":       "blacklist",
            })
        print(f"[AbuseIPDB] Fetched {len(iocs)} malicious IPs.")
        return iocs
    except Exception as e:
        print(f"[AbuseIPDB] Error: {e}")
        return []

def fetch_threatfox(days=3):
    print("[ThreatFox] Skipping — using AbuseIPDB only.")
    return []