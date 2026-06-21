"""Command-line entrypoint: python -m logtriage [logfile]."""
from __future__ import annotations

import argparse
import sys

from rich.console import Console

from .detect import run_all
from .models import Severity
from .parsers import parse_lines
from .report import render_console, render_json


def _read_lines(path: str | None):
    if path is None or path == "-":
        return sys.stdin.readlines()
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.readlines()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="logtriage",
        description="Read-only triage of OpenSSH authentication logs (reads a file or stdin).",
    )
    parser.add_argument("logfile", nargs="?", help="Path to auth.log (default: stdin)")
    parser.add_argument("--year", type=int, default=None, help="Year for the year-less syslog timestamps")
    parser.add_argument("--format", default="console", choices=["console", "json"])
    parser.add_argument(
        "--fail-on",
        default="high",
        choices=[s.name.lower() for s in Severity],
        help="Exit non-zero if a finding at or above this severity is present.",
    )
    args = parser.parse_args(argv)

    events = parse_lines(_read_lines(args.logfile), args.year)
    findings = run_all(events)

    if args.format == "json":
        print(render_json(findings))
    else:
        render_console(findings, Console())

    threshold = Severity[args.fail_on.upper()]
    if any(f.severity >= threshold for f in findings):
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
