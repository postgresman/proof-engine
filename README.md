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

## Source identity

Inside a Git repository, identify the source files that are present:

```bash
proof inspect
```

It shows the commit, the working-tree state (`clean`, `dirty`, or `unknown`), a
SHA-256 fingerprint of the source files, and basic runtime facts. A commit alone is
not enough, because the working tree can contain changes that no commit records.
Ignored files, such as an ignored `vendor/` directory, are not covered.

The command does not run project code itself. It exits with 0 when the source is identified,
even if it is dirty, and with 1 when the identity is unknown or cannot be
established. It requires Git 2.32 or newer on Linux or macOS.

The fingerprint identifies the source; it does not show that the source is correct.
See the [fingerprint specification](docs/specifications/proof-source-tree-v1.md) for
what is included, the exact algorithm, and its limitations. Do not rely on the result if
untrusted processes can change the repository during the inspection; the
[threat model](docs/threat-model.md#repository-root-replacement-while-git-runs) explains
why.
