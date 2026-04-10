import schedule
import time
import yaml
from securewatch.ingestion.feed_fetcher import fetch_abuseipdb, fetch_threatfox
from securewatch.ingestion.normaliser   import store_iocs
from securewatch.intel.scorer           import score_iocs

def get_config():
    with open("config.yaml", "r") as f:
        return yaml.safe_load(f)

def fetch_job():
    print(f"\n[Scheduler] Running scheduled feed fetch...")
    iocs  = fetch_abuseipdb()
    iocs += fetch_threatfox()
    iocs  = score_iocs(iocs)
    store_iocs(iocs)
    print(f"[Scheduler] Feed fetch complete.\n")

def start_scheduler():
    config   = get_config()
    interval = config["feeds"].get("fetch_interval_hours", 6)

    print(f"[Scheduler] Starting — feeds will refresh every {interval} hours.")
    print(f"[Scheduler] Press Ctrl+C to stop.\n")

    fetch_job()

    schedule.every(interval).hours.do(fetch_job)

    try:
        while True:
            schedule.run_pending()
            time.sleep(60)
    except KeyboardInterrupt:
        print("\n[Scheduler] Stopped.")