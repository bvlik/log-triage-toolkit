"""Tests for the pure sshd line parsers (no files needed)."""
from datetime import datetime, timezone

from logtriage.models import ACCEPTED, FAILED, INVALID_USER
from logtriage.parsers import parse_auth_line, parse_lines, parse_timestamp

FAILED_LINE = "Jun 21 10:00:00 host sshd[123]: Failed password for root from 203.0.113.7 port 51234 ssh2"
INVALID_LINE = "Jun 21 10:00:01 host sshd[123]: Failed password for invalid user admin from 203.0.113.7 port 51235 ssh2"
ACCEPTED_LINE = "Jun 21 10:00:02 host sshd[123]: Accepted publickey for deploy from 198.51.100.4 port 4022 ssh2"


def test_failed_password_is_parsed():
    e = parse_auth_line(FAILED_LINE, year=2026)
    assert e is not None
    assert e.outcome == FAILED
    assert e.user == "root"
    assert e.source_ip == "203.0.113.7"
    assert e.method == "password"


def test_invalid_user_is_flagged():
    e = parse_auth_line(INVALID_LINE, year=2026)
    assert e.outcome == INVALID_USER
    assert e.user == "admin"


def test_accepted_publickey_is_parsed():
    e = parse_auth_line(ACCEPTED_LINE, year=2026)
    assert e.outcome == ACCEPTED
    assert e.method == "publickey"
    assert e.source_ip == "198.51.100.4"


def test_non_auth_line_is_ignored():
    assert parse_auth_line("Jun 21 10:00:03 host CRON[1]: pam_unix session opened", year=2026) is None


def test_timestamp_parsed_as_utc():
    assert parse_timestamp(FAILED_LINE, 2026) == datetime(2026, 6, 21, 10, 0, 0, tzinfo=timezone.utc)


def test_single_digit_day_double_space():
    line = "Jun  3 09:08:07 host sshd[1]: Failed password for root from 10.0.0.1 port 22 ssh2"
    assert parse_timestamp(line, 2026) == datetime(2026, 6, 3, 9, 8, 7, tzinfo=timezone.utc)


def test_parse_lines_drops_noise():
    events = parse_lines([FAILED_LINE, "garbage", ACCEPTED_LINE], year=2026)
    assert [e.outcome for e in events] == [FAILED, ACCEPTED]
