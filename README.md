# PROOF Engine

**Evidence-based software verification.**

PROOF is an open-source engine designed to make software verification
transparent, reproducible, portable, and independently verifiable.

> Every claim must have evidence.
> Every evidence must be independently verifiable.

## Project status

Early development. The initial release focuses on PHP projects.

## Goals

- Execute configurable software verification checks.
- Capture source and execution environment information.
- Generate portable verification evidence.
- Sign evidence cryptographically.
- Verify evidence offline and independently.

PROOF does not claim to prove absolute software correctness.
It provides verifiable evidence for explicitly defined checks,
source revisions, and execution environments.

## Initial technology

- Python 3.12+
- PHP 8.3+
- Docker
- in-toto Statement v1
- DSSE
- Ed25519
- SHA-256

## Development setup

```bash
python3.14 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
