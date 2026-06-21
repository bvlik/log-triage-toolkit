"""Core domain models."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.name


# Outcomes parsed from sshd log lines.
FAILED = "failed"
ACCEPTED = "accepted"
INVALID_USER = "invalid_user"


@dataclass(frozen=True)
class AuthEvent:
    """A single parsed sshd authentication event."""

    outcome: str
    user: str
    source_ip: str
    timestamp: datetime | None = None
    method: str = "password"
    raw: str = ""


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    source_ip: str
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.name
        return d
