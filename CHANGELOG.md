# Changelog

## 0.2.0 - 2026-12-29

- Added optional cryptographic verification extra (`webauthn-audit[crypto]`):
  - Assertion signature verification over `authenticatorData || SHA-256(clientDataJSON)` for
    COSE algorithms `ES256` (-7), `ES384` (-35), `ES512` (-36), `RS256` (-257),
    `PS256` (-37), and `EdDSA` (-8, Ed25519), emitting critical finding `WAC-046` on failure.
  - Attestation statement cryptographic verification for `packed` (self-attestation and `x5c`
    certificate signature, chain, BasicConstraints, validity window, and AAGUID extension) and
    `fido-u2f`, emitting critical finding `WAC-047` on failure.
  - Added `--verify-crypto` / `--no-verify-crypto` CLI flags and `policy.verify_crypto` config
    setting, preserving zero mandatory runtime dependencies on Python 3.11+.
- Added `webauthn-audit explain RULE_ID` subcommand and `--explain RULE_ID` CLI flag to inspect
  any catalog rule's rationale, spec reference, and remediation.
- Fixed `mypy src` conditional `tomllib`/`tomli` import so strict type-checking passes on
  Python 3.12+ without `tomli` installed.
- Replaced `assert` in origin validation with explicit control flow (eliminating Bandit B101).
- Improved GitHub Action (`action.yml`) with `config` and `verify-crypto` inputs, pip caching,
  and stricter input validation.
- Added PyPI Trusted Publishing (`pypa/gh-action-pypi-publish@release/v1`) to release workflow
  and expanded CI matrix to Python 3.14 plus minimal-install verification.

## 0.1.0 - 2026-10-25

- Initial offline option, registration, authentication, and paired-ceremony auditing.
- Strict base64url, CBOR, authenticator-data, COSE-key, and client-data parsing.
- Baseline, passkey, and high-assurance policy profiles.
- Text, stable JSON, and SARIF 2.1.0 output with baseline filtering.
- Forty-five referenced rules covering bindings, flags, counters, privacy,
  algorithms, descriptors, attestation, extensions, and schema validation.
