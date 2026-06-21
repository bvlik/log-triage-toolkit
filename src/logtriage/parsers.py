"""Pure parsers for OpenSSH (sshd) syslog authentication lines.

No I/O here so every function is trivially unit-testable.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from .models import ACCEPTED, FAILED, INVALID_USER, AuthEvent

# Example lines handled:
#   Jun 21 10:00:00 host sshd[123]: Failed password for root from 203.0.113.7 port 51234 ssh2
#   Jun 21 10:00:01 host sshd[123]: Failed password for invalid user admin from 203.0.113.7 port 51235 ssh2
#   Jun 21 10:00:02 host sshd[123]: Accepted publickey for deploy from 198.51.100.4 port 4022 ssh2
_LINE = re.compile(
    r"(?P<outcome>Failed|Accepted)\s+(?P<method>\w+)\s+for\s+"
    r"(?P<invalid>invalid user\s+)?(?P<user>\S+)\s+from\s+"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+\d+"
)

_SYSLOG_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b")


def parse_timestamp(line: str, year: int) -> datetime | None:
    """Parse the leading syslog timestamp (which carries no year) as UTC.

    Syslog uses a single space for two-digit days and two spaces for one-digit
    days; we normalise the whitespace before parsing.
    """
    m = _SYSLOG_TS.match(line)
    if not m:
        return None
    raw = " ".join(m.group("ts").split())
    try:
        dt = datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc)


def parse_auth_line(line: str, year: int | None = None) -> AuthEvent | None:
    """Parse one sshd line into an AuthEvent, or None if it is not an auth event."""
    m = _LINE.search(line)
    if not m:
        return None

    if m.group("outcome") == "Accepted":
        outcome = ACCEPTED
    elif m.group("invalid"):
        outcome = INVALID_USER
    else:
        outcome = FAILED

    ts = parse_timestamp(line, year if year is not None else datetime.now(timezone.utc).year)
    return AuthEvent(
        outcome=outcome,
        user=m.group("user"),
        source_ip=m.group("ip"),
        timestamp=ts,
        method=m.group("method").lower(),
        raw=line.rstrip("\n"),
    )


def parse_lines(lines, year: int | None = None) -> list[AuthEvent]:
    """Parse an iterable of log lines, dropping the ones that are not auth events."""
    events = []
    for line in lines:
        event = parse_auth_line(line, year)
        if event is not None:
            events.append(event)
    return events
