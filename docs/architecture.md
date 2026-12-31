
# PROOF Architecture

## Mission

PROOF produces portable evidence for explicitly defined software
verification claims.

## Initial architecture

1. CLI
2. Configuration loader
3. Source collector
4. Execution orchestrator
5. Docker runner
6. Language-specific adapters
7. Evidence collector
8. PEF statement builder
9. DSSE signer
10. Offline verifier
11. Human-readable reporter

## Project identity

The `proof.identity` package implements the source collector. It produces one
immutable result with three separately reported parts:

- Git identity: commit, branch, sanitized `origin` URL, and working-tree state.
- Source fingerprint: a digest of the files themselves, defined by
  [`proof-source-tree-v1`](specifications/proof-source-tree-v1.md).
- Runtime identity: facts about the environment, never part of the fingerprint.

Git access, file access, and runtime probes are separate modules, but the parts are not
independent of each other: Git supplies the list of paths that the fingerprint covers.
They are collected one after another, not atomically, and need not describe the same
moment. The result does not depend on any evidence format.

The Git state and the fingerprint are separate signals. Neither covers ignored files;
the specification defines the exact boundary.

Only PROOF's own file access is tied to a verified descriptor of the repository root.
Git runs as a separate program with the root's path as its working directory, and it
resolves the repository and its metadata by itself. PROOF checks the root's identity
before each Git command and at the end. This detects a replaced root that is still in
place at a check, but it cannot prove that the path was stable while a command ran. Git
facts can therefore come from another repository than the fingerprinted files. This
residual race is accepted for v1 and described in the
[threat model](threat-model.md#repository-root-replacement-while-git-runs).

## Design principles

- Core engine is independent of Laravel.
- Integrations must not be required by the core.
- Evidence must be portable.
- Verification must support offline operation.
- Security-sensitive behavior must be explicit.

## Evidence and trust

Integrity, authenticity, and truthfulness are separate properties.

A valid signature protects evidence integrity and authenticates
the signing key under the configured trust model.

It does not independently prove that a runner honestly executed
the claimed checks.
