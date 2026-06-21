# Contributing

Thanks for your interest! This toolkit is **read-only**: it parses logs you give it
and never connects anywhere or modifies the source files.

## Dev setup
```bash
pip install -r requirements.txt
pip install pytest ruff bandit
```

## Before opening a PR
- `ruff check .` — lint
- `bandit -r src` — security scan
- `python -m compileall src` — syntax
- `PYTHONPATH=src pytest -q` — tests

## Adding a detector
Add a pure function in `detect.py` that takes `list[AuthEvent]` and returns
`list[Finding]`, then register it in `ALL_DETECTORS`. Keep the logic pure (no I/O)
so it can be unit-tested directly, like the existing detectors.

## Conventions
- Conventional commit messages (`feat:`, `fix:`, `docs:`, `test:`)
- ASCII-only console output (`[PASS]` / `[REJECT]`) so it runs cleanly on Windows.
