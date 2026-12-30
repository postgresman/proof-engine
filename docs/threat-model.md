
# Threat Model

## Assets

- Source code and revision identity.
- Verification results.
- Evidence bundles.
- Signing keys.
- Execution environment metadata.

## Threats

- Evidence modification.
- Forged or untrusted signatures.
- Incorrect source revision attribution.
- Malicious project code.
- Secret leakage.
- Resource exhaustion.
- Compromised execution infrastructure.

## Initial mitigations

- SHA-256 digests.
- Ed25519 signatures through DSSE.
- Trusted public-key verification.
- Offline verification.
- Docker isolation with restricted permissions.
- No secrets in evidence by default.

## Limitations

Docker is not a complete security boundary.
A compromised host or dishonest runner can produce misleading evidence.

PROOF must communicate these limitations clearly.
