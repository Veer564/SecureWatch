from rich.console import Console
from rich.table   import Table
from rich.panel   import Panel
from rich.text    import Text
from rich         import box
from datetime     import datetime

console = Console()

SEVERITY_COLOURS = {
    "CRITICAL": "bold red",
    "HIGH":     "bold red",
    "MEDIUM":   "bold yellow",
    "LOW":      "bold green",
    "INFO":     "bold blue",
}

SEVERITY_ICONS = {
    "CRITICAL": "!! ",
    "HIGH":     "!  ",
    "MEDIUM":   "~  ",
    "LOW":      ".  ",
    "INFO":     "i  ",
}

def print_banner():
    console.print()
    console.print(Panel.fit(
        "[bold red]SecureWatch[/bold red] "
        "[white]— Threat Detection & Intelligence Platform[/white]\n"
        f"[dim]Run started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/dim]",
        border_style="red",
        padding=(0, 2),
    ))
    console.print()

def print_alerts(alerts):
    if not alerts:
        console.print(Panel(
            "[bold green]No alerts detected. System looks clean.[/bold green]",
            border_style="green",
            padding=(0, 2),
        ))
        return

    critical = [a for a in alerts if a.get("severity") == "CRITICAL"]
    high     = [a for a in alerts if a.get("severity") == "HIGH"]
    medium   = [a for a in alerts if a.get("severity") == "MEDIUM"]
    low      = [a for a in alerts if a.get("severity") == "LOW"]

    table = Table(
        title="Active Alerts",
        box=box.ROUNDED,
        show_lines=True,
        title_style="bold white",
        header_style="bold white",
    )

    table.add_column("",            width=3)
    table.add_column("Severity",    style="bold",    width=10)
    table.add_column("Rule",        style="cyan",    width=16)
    table.add_column("Description", style="white",   width=44)
    table.add_column("Source IP",   style="magenta", width=18)
    table.add_column("User",        style="yellow",  width=10)
    table.add_column("Time",        style="dim",     width=18)

    for alert in alerts:
        severity = alert.get("severity", "LOW")
        colour   = SEVERITY_COLOURS.get(severity, "white")
        icon     = SEVERITY_ICONS.get(severity, "   ")
        table.add_row(
            f"[{colour}]{icon}[/{colour}]",
            f"[{colour}]{severity}[/{colour}]",
            alert.get("rule_name",   "—"),
            alert.get("description", "—"),
            alert.get("source_ip")  or "—",
            alert.get("username")   or "—",
            alert.get("timestamp")  or "—",
        )

    console.print(table)
    console.print()

    summary = (
        f"[bold red]{len(critical)} CRITICAL[/bold red]  "
        f"[bold red]{len(high)} HIGH[/bold red]  "
        f"[bold yellow]{len(medium)} MEDIUM[/bold yellow]  "
        f"[bold green]{len(low)} LOW[/bold green]"
    )
    console.print(Panel(
        f"[bold white]{len(alerts)} alert(s) detected[/bold white]   {summary}",
        border_style="red" if (critical or high) else "yellow",
        padding=(0, 2),
    ))
    console.print()

def print_ioc_result(value, result):
    if result:
        confidence = result.get("confidence", 0)
        if confidence >= 80:
            colour = "bold red"
            label  = "MALICIOUS"
        elif confidence >= 50:
            colour = "bold yellow"
            label  = "SUSPICIOUS"
        else:
            colour = "bold yellow"
            label  = "LOW CONFIDENCE"

        console.print()
        console.print(Panel(
            f"[{colour}]{label}[/{colour}]  {value}\n\n"
            f"[dim]Source:[/dim]      {result.get('source', '—')}\n"
            f"[dim]Confidence:[/dim]  {result.get('confidence', '—')}\n"
            f"[dim]Last seen:[/dim]   {result.get('last_seen', '—')}\n"
            f"[dim]Tags:[/dim]        {result.get('tags', '—')}",
            border_style="red" if confidence >= 80 else "yellow",
            padding=(1, 2),
        ))
        console.print()
    else:
        console.print()
        console.print(Panel(
            f"[bold green]CLEAN[/bold green]  {value}\n\n"
            f"[dim]Not found in threat intelligence database.[/dim]",
            border_style="green",
            padding=(1, 2),
        ))
        console.print()

def print_stats(stats):
    console.print()
    table = Table(
        title="SecureWatch Database Stats",
        box=box.SIMPLE,
        title_style="bold white",
        header_style="bold white",
        show_header=False,
    )
    table.add_column("Metric", style="dim",        width=25)
    table.add_column("Value",  style="bold white", width=15)

    table.add_row("Total events parsed",    str(stats.get("events",   0)))
    table.add_row("Total alerts fired",     str(stats.get("alerts",   0)))
    table.add_row("IOCs in database",       str(stats.get("iocs",     0)))
    table.add_row("Whitelisted entries",    str(stats.get("whitelist",0)))
    table.add_row("Critical alerts",        str(stats.get("critical", 0)))
    table.add_row("High alerts",            str(stats.get("high",     0)))
    table.add_row("Medium alerts",          str(stats.get("medium",   0)))

    console.print(table)
    console.print()