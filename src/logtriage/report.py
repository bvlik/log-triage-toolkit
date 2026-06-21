"""Console (rich) and JSON rendering of findings."""
from __future__ import annotations

import json

from rich.console import Console
from rich.table import Table

from .models import Finding, Severity

_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def render_console(findings: list[Finding], console: Console | None = None) -> None:
    console = console or Console()
    if not findings:
        console.print("[green][PASS][/green] No suspicious authentication patterns found.")
        return

    table = Table(title="SSH authentication findings")
    table.add_column("Severity")
    table.add_column("Rule")
    table.add_column("Source IP")
    table.add_column("Detail")
    for f in findings:
        table.add_row(
            f"[{_STYLE[f.severity]}]{f.severity.name}[/]",
            f.rule_id,
            f.source_ip,
            f.detail,
        )
    console.print(table)


def render_json(findings: list[Finding]) -> str:
    return json.dumps([f.to_dict() for f in findings], indent=2)
