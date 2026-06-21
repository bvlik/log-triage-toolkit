"""Pure detection logic over parsed AuthEvents.

Each detector takes a list of AuthEvent and returns Findings; no I/O, so the
thresholds and edge cases are easy to unit-test.
"""
from __future__ import annotations

from collections import defaultdict

from .models import ACCEPTED, FAILED, INVALID_USER, AuthEvent, Finding, Severity

_FAILURE_OUTCOMES = (FAILED, INVALID_USER)


def brute_force_sources(events: list[AuthEvent], threshold: int = 10) -> list[Finding]:
    """Source IPs with at least `threshold` failed/invalid-user attempts."""
    by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for e in events:
        if e.outcome in _FAILURE_OUTCOMES:
            by_ip[e.source_ip].append(e)

    findings: list[Finding] = []
    for ip, attempts in sorted(by_ip.items()):
        if len(attempts) < threshold:
            continue
        users = sorted({a.user for a in attempts})
        findings.append(
            Finding(
                rule_id="BF-FAILED",
                title="Repeated failed SSH logins from a single source",
                severity=Severity.HIGH,
                source_ip=ip,
                detail=f"{len(attempts)} failed attempts across {len(users)} username(s).",
                evidence={"attempts": len(attempts), "users": users[:20]},
            )
        )
    return findings


def successful_after_failures(events: list[AuthEvent], min_failures: int = 5) -> list[Finding]:
    """A successful login from an IP that had >= `min_failures` prior failures.

    This is the high-signal "the brute force may have worked" case. Order matters:
    only an Accepted event that comes *after* the failures counts.
    """
    failures: dict[str, int] = defaultdict(int)
    findings: list[Finding] = []
    for e in events:
        if e.outcome in _FAILURE_OUTCOMES:
            failures[e.source_ip] += 1
        elif e.outcome == ACCEPTED and failures.get(e.source_ip, 0) >= min_failures:
            findings.append(
                Finding(
                    rule_id="BF-SUCCESS",
                    title="Successful SSH login after repeated failures",
                    severity=Severity.CRITICAL,
                    source_ip=e.source_ip,
                    detail=(
                        f"Login accepted for '{e.user}' after {failures[e.source_ip]} "
                        f"prior failed attempts from the same IP."
                    ),
                    evidence={"user": e.user, "prior_failures": failures[e.source_ip]},
                )
            )
    return findings


def invalid_user_sweeps(events: list[AuthEvent], threshold: int = 5) -> list[Finding]:
    """Source IPs probing many distinct non-existent usernames (account enumeration)."""
    users_by_ip: dict[str, set[str]] = defaultdict(set)
    for e in events:
        if e.outcome == INVALID_USER:
            users_by_ip[e.source_ip].add(e.user)

    findings: list[Finding] = []
    for ip, users in sorted(users_by_ip.items()):
        if len(users) < threshold:
            continue
        findings.append(
            Finding(
                rule_id="ENUM-USERS",
                title="Username enumeration (many invalid users)",
                severity=Severity.MEDIUM,
                source_ip=ip,
                detail=f"{len(users)} distinct invalid usernames probed.",
                evidence={"distinct_users": len(users), "sample": sorted(users)[:20]},
            )
        )
    return findings


ALL_DETECTORS = (brute_force_sources, successful_after_failures, invalid_user_sweeps)


def run_all(events: list[AuthEvent]) -> list[Finding]:
    findings: list[Finding] = []
    for detector in ALL_DETECTORS:
        findings.extend(detector(events))
    return sorted(findings, key=lambda f: f.severity, reverse=True)
