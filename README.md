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
```

## Configuration

A project describes its verification checks in a `proof.yaml` file:

```yaml
version: 1

project:
  name: example-laravel-app
  type: php

verification:
  profile: laravel
  checks:
    - id: php-tests
      name: PHP Tests
      command: [php, artisan, test]
      required: true
      timeout: 600
```

Validate it with:

```bash
proof validate                     # uses ./proof.yaml
proof validate path/to/proof.yaml
```

Validation never executes the configured commands. A valid configuration is
well-formed; it says nothing about whether the checks would pass.

See the [configuration specification](docs/specifications/proof-config-v1.md)
for all fields and constraints.
