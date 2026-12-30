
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
