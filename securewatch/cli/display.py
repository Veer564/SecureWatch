from rich.console import Console
from rich.table   import Table
from rich         import box

console = Console()

SEVERITY_COLOURS = {
    "HIGH":   "bold red",
    "MEDIUM": "bold yellow",
    "LOW":    "bold green",
    "INFO":   "bold blue",
}

def print_alerts(alerts):
    if not alerts:
        console.print("\n[bold green]No alerts detected. System looks clean.[/bold green]\n")
        return

    table = Table(
        title="SecureWatch — Active Alerts",
        box=box.ROUNDED,
        show_lines=True,
        title_style="bold white",
    )

    table.add_column("Severity",    style="bold",  width=10)
    table.add_column("Rule",        style="cyan",  width=16)
    table.add_column("Description", style="white", width=45)
    table.add_column("Source IP",   style="magenta", width=18)
    table.add_column("User",        style="yellow",  width=12)
    table.add_column("Time",        style="dim",     width=18)

    for alert in alerts:
        severity = alert.get("severity", "LOW")
        colour   = SEVERITY_COLOURS.get(severity, "white")
        table.add_row(
            f"[{colour}]{severity}[/{colour}]",
            alert.get("rule_name",   "—"),
            alert.get("description", "—"),
            alert.get("source_ip")  or "—",
            alert.get("username")   or "—",
            alert.get("timestamp")  or "—",
        )

    console.print()
    console.print(table)
    console.print(f"\n[bold red]{len(alerts)} alert(s) detected.[/bold red]\n")

def print_ioc_result(value, result):
    if result:
        console.print(f"\n[bold red]MALICIOUS[/bold red] — "
                      f"{value} found in threat intel database")
        console.print(f"  Source:     {result.get('source', '—')}")
        console.print(f"  Confidence: {result.get('confidence', '—')}")
        console.print(f"  Last seen:  {result.get('last_seen', '—')}\n")
    else:
        console.print(f"\n[bold green]CLEAN[/bold green] — "
                      f"{value} not found in threat intel database\n")