import json
import csv
import os
from datetime import datetime

def export_json(alerts, filename):
    os.makedirs("data/exports", exist_ok=True)
    path = f"data/exports/{filename}.json"
    with open(path, "w") as f:
        json.dump({
            "generated_at": datetime.now().isoformat(),
            "total_alerts": len(alerts),
            "alerts":       alerts,
        }, f, indent=2)
    print(f"[Export] JSON report saved to {path}")
    return path

def export_csv(alerts, filename):
    os.makedirs("data/exports", exist_ok=True)
    path = f"data/exports/{filename}.csv"
    if not alerts:
        print("[Export] No alerts to export.")
        return None

    fields = ["timestamp", "rule_name", "severity",
              "description", "source_ip", "username"]

    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(alerts)

    print(f"[Export] CSV report saved to {path}")
    return path

def export_report(alerts, filename):
    export_json(alerts, filename)
    export_csv(alerts,  filename)