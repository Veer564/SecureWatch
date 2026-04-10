import click
import yaml
from securewatch.storage.db             import init_db, get_connection
from securewatch.intel.whitelist        import seed_whitelist
from securewatch.ingestion.feed_fetcher import fetch_abuseipdb, fetch_threatfox
from securewatch.ingestion.normaliser   import store_iocs
from securewatch.ingestion.log_parser   import parse_log_file
from securewatch.intel.scorer           import score_iocs
from securewatch.detection.rule_engine  import run_all_rules, save_alerts
from securewatch.cli.display            import (
    print_alerts, print_ioc_result,
    print_stats,  print_banner,
)
from securewatch.cli.exporter           import export_report

def get_config():
    with open("config.yaml", "r") as f:
        return yaml.safe_load(f)

@click.group()
def cli():
    """SecureWatch — Threat Detection & Intelligence Platform."""
    pass

@cli.command()
def setup():
    """Initialise database and seed whitelist."""
    init_db()
    seed_whitelist()
    click.echo("[Setup] Done.")

@cli.command()
def fetch():
    """Fetch latest IOCs from threat intelligence feeds."""
    iocs  = fetch_abuseipdb()
    iocs += fetch_threatfox()
    iocs  = score_iocs(iocs)
    store_iocs(iocs)

@cli.command()
@click.argument("logfile", default=None, required=False)
@click.option("--export", "export_name", default=None,
              help="Export alerts to JSON and CSV with this filename.")
def run(logfile, export_name):
    """Parse logs and run all detection rules."""
    print_banner()
    config  = get_config()
    logfile = logfile or config["logs"]["test_path"]
    init_db()
    seed_whitelist()
    parse_log_file(logfile)
    alerts = run_all_rules()
    save_alerts(alerts)
    print_alerts(alerts)
    if export_name:
        export_report(alerts, export_name)

@cli.command()
@click.argument("value")
def check(value):
    """Check if an IP, domain, or hash is a known malicious IOC."""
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
@click.option("--export", "export_name", default=None,
              help="Export alerts to JSON and CSV with this filename.")
def alerts(export_name):
    """Show all saved alerts from the database."""
    conn   = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT timestamp, rule_name, description,
               source_ip, username, severity
        FROM alerts
        ORDER BY timestamp DESC
        LIMIT 50
    """)
    rows = cursor.fetchall()
    conn.close()

    formatted = [
        {
            "timestamp":   r[0],
            "rule_name":   r[1],
            "description": r[2],
            "source_ip":   r[3],
            "username":    r[4],
            "severity":    r[5],
        }
        for r in rows
    ]
    print_alerts(formatted)
    if export_name:
        export_report(formatted, export_name)

@cli.command()
def stats():
    """Show database statistics."""
    conn   = get_connection()
    cursor = conn.cursor()

    def count(table, where=""):
        cursor.execute(f"SELECT COUNT(*) FROM {table} {where}")
        return cursor.fetchone()[0]

    data = {
        "events":    count("events"),
        "alerts":    count("alerts"),
        "iocs":      count("iocs"),
        "whitelist": count("whitelist"),
        "critical":  count("alerts", "WHERE severity='CRITICAL'"),
        "high":      count("alerts", "WHERE severity='HIGH'"),
        "medium":    count("alerts", "WHERE severity='MEDIUM'"),
    }
    conn.close()
    print_stats(data)

if __name__ == "__main__":
    cli()