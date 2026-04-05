import click
from securewatch.storage.db          import init_db
from securewatch.intel.whitelist      import seed_whitelist
from securewatch.ingestion.feed_fetcher import fetch_abuseipdb, fetch_threatfox
from securewatch.ingestion.normaliser   import store_iocs
from securewatch.ingestion.log_parser   import parse_log_file
from securewatch.intel.scorer           import score_iocs
from securewatch.detection.rule_engine  import run_all_rules, save_alerts
from securewatch.cli.display            import print_alerts, print_ioc_result
from securewatch.storage.db             import get_connection
import yaml

def get_config():
    with open("config.yaml", "r") as f:
        return yaml.safe_load(f)

@click.group()
def cli():
    pass

@cli.command()
def setup():
    """Initialise database and seed whitelist."""
    init_db()
    seed_whitelist()
    click.echo("[Setup] Done.")

@cli.command()
def fetch():
    """Fetch latest IOCs from threat intel feeds."""
    iocs  = fetch_abuseipdb()
    iocs += fetch_threatfox()
    iocs  = score_iocs(iocs)
    store_iocs(iocs)

@cli.command()
@click.argument("logfile", default=None, required=False)
def run(logfile):
    """Parse logs and run all detection rules."""
    config  = get_config()
    logfile = logfile or config["logs"]["test_path"]
    init_db()
    seed_whitelist()
    parse_log_file(logfile)
    alerts = run_all_rules()
    save_alerts(alerts)
    print_alerts(alerts)

@cli.command()
@click.argument("value")
def check(value):
    """Check if an IP, domain or hash is a known IOC."""
    conn   = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT source, confidence, last_seen, tags
        FROM iocs WHERE value = ?
    """, (value,))
    result = cursor.fetchone()
    conn.close()

    if result:
        print_ioc_result(value, {
            "source":     result[0],
            "confidence": result[1],
            "last_seen":  result[2],
            "tags":       result[3],
        })
    else:
        print_ioc_result(value, None)

@cli.command()
def alerts():
    """Show all saved alerts."""
    conn   = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 50")
    rows = cursor.fetchall()
    conn.close()
    formatted = [
        {
            "rule_name":   r[2],
            "severity":    r[6],
            "description": r[3],
            "source_ip":   r[4],
            "username":    r[5],
            "timestamp":   r[1],
        }
        for r in rows
    ]
    print_alerts(formatted)

if __name__ == "__main__":
    cli()