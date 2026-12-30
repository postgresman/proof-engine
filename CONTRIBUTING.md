
# Contributing to PROOF

Thank you for your interest in contributing.

## Development setup

Use Python 3.12 or newer, below 3.16.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Before submitting changes

Run:

```bash
pytest --cov=proof --cov-report=term-missing
ruff check .
ruff format --check .
mypy
```

All checks must pass.

## Development principles

- Keep modules focused and small.
- Prefer explicit behavior over implicit fallbacks.
- Never silently treat missing tools as successful checks.
- Never commit secrets, private keys, or credentials.
- Add tests for new behavior and security-sensitive changes.
- Document significant architectural decisions.

## Pull requests

Explain the motivation, implementation, tests, and any security implications.
