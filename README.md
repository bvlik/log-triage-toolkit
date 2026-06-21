<div align="center">

# 🛡️ log-triage-toolkit

**Read-only triage of OpenSSH authentication logs.**
Parses `auth.log` (file or stdin) and flags brute-force sources, successful logins
after repeated failures, and username-enumeration sweeps — with severity and a JSON mode for pipelines.

[![CI](https://github.com/bvlik/log-triage-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/bvlik/log-triage-toolkit/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.10+-0A1929?style=for-the-badge&logo=python&logoColor=12ABDB)
![Read--only](https://img.shields.io/badge/Mode-Read--only-0070AD?style=for-the-badge)

</div>

---

## Why

When an SSH host gets hammered, the signal is buried in thousands of `Failed password`
lines. This toolkit turns a raw `auth.log` into a short, prioritised list of findings —
no agent, no network calls, just pure parsing and detection logic that is easy to audit and test.

> ⚠️ **Read-only.** It reads logs you hand it and never modifies them or connects anywhere.

## Detectors

| ID | Detector | Severity |
|----|----------|----------|
| `BF-FAILED` | Many failed logins from one source IP | High |
| `BF-SUCCESS` | A successful login **after** repeated failures from the same IP | Critical |
| `ENUM-USERS` | One IP probing many distinct invalid usernames | Medium |

## Usage

```bash
pip install -r requirements.txt

# From a file
python -m logtriage examples/auth.log

# From a pipe (e.g. live tail or journalctl)
journalctl -u ssh --no-pager | python -m logtriage -

# JSON for downstream tooling; exit code reflects the worst finding
python -m logtriage examples/auth.log --format json --fail-on critical
```

The exit code is non-zero when a finding at or above `--fail-on` (default `high`) is present,
so it drops straight into a CI step or a cron alert.

## Design

```
parsers.py   pure: sshd line -> AuthEvent (regex, UTC timestamps)
detect.py    pure: list[AuthEvent] -> list[Finding] (each detector unit-tested)
report.py    rich console + JSON rendering
cli.py       file/stdin, severity-based exit code
```

Every parser and detector is a pure function, which is why the test suite can cover the
edge cases (ordering, thresholds, single-digit syslog days) without any fixtures.

## Roadmap
- [ ] Time-window correlation (N failures within M seconds)
- [ ] GeoIP / impossible-travel enrichment (offline DB)
- [ ] systemd-journal and CEF output formats
