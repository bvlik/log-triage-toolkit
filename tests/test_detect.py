"""Tests for the pure detectors."""
from logtriage.detect import (
    brute_force_sources,
    invalid_user_sweeps,
    run_all,
    successful_after_failures,
)
from logtriage.models import ACCEPTED, FAILED, INVALID_USER, AuthEvent, Severity


def _ev(outcome, ip, user="root"):
    return AuthEvent(outcome=outcome, user=user, source_ip=ip)


def test_brute_force_threshold():
    events = [_ev(FAILED, "1.1.1.1") for _ in range(10)]
    findings = brute_force_sources(events, threshold=10)
    assert len(findings) == 1
    assert findings[0].source_ip == "1.1.1.1"
    assert findings[0].evidence["attempts"] == 10


def test_brute_force_below_threshold_is_silent():
    events = [_ev(FAILED, "1.1.1.1") for _ in range(9)]
    assert brute_force_sources(events, threshold=10) == []


def test_success_after_failures_is_critical():
    events = [_ev(FAILED, "2.2.2.2") for _ in range(5)] + [_ev(ACCEPTED, "2.2.2.2", "admin")]
    findings = successful_after_failures(events, min_failures=5)
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].evidence["prior_failures"] == 5


def test_success_before_failures_is_ignored():
    # Order matters: an early success should not be flagged.
    events = [_ev(ACCEPTED, "3.3.3.3")] + [_ev(FAILED, "3.3.3.3") for _ in range(6)]
    assert successful_after_failures(events, min_failures=5) == []


def test_invalid_user_sweep():
    events = [_ev(INVALID_USER, "4.4.4.4", user=f"u{i}") for i in range(5)]
    findings = invalid_user_sweeps(events, threshold=5)
    assert findings[0].evidence["distinct_users"] == 5


def test_run_all_sorts_critical_first():
    events = (
        [_ev(FAILED, "5.5.5.5") for _ in range(10)]
        + [_ev(ACCEPTED, "5.5.5.5")]
    )
    findings = run_all(events)
    assert findings[0].severity == Severity.CRITICAL
