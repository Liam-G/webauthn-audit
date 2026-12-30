# Changelog

## Unreleased

- The message about the missing optional dependency suggested installing the extra of this
  package, which is not on PyPI. It now names `cryptography` itself.

## 0.2.1 - 2026-12-30

This release corrects the cryptographic verification written for 0.2.0. Version 0.2.0 was never
tagged or published, so 0.2.1 is the first release that contains it.

### Fixed

- `--verify-crypto` reported a clean result when nothing had been verified: without a stored key,
  with an unsupported algorithm, or with `tpm`, `android-key`, `android-safetynet`, `apple`, and
  unknown attestation formats. These are now `WAC-048` (high) findings.
- An assertion could be verified with a `credentialPublicKey` placed next to the response, which an
  attacker controls. Only `expected.credentialPublicKey` is used now.
- A malformed certificate or key could stop the whole run, hiding the results of every other
  artifact. It is now a failed verification of that artifact.
- `packed` certificates were accepted without the subject fields that WebAuthn Level 3 §8.2.1
  requires, with a critical AAGUID extension, or when issued by a certificate that is not a CA.
- An expired attestation certificate was a critical `WAC-047` failure, and hid whether the
  signature was valid. The signature is now checked first, and the validity period is `WAC-049`
  (low), for `fido-u2f` as well.
- `PS256` accepted any salt length; it must be 32 bytes (RFC 8230 §2).
- The verification outcome was dropped when more than one artifact was audited, and was shown only
  in JSON. It is now in text, JSON, and SARIF for every artifact, and certificate-based results
  state `trustAnchor: "not-checked"`.
- Deeply nested JSON, `authenticatorSelection: null`, and objects in `hints` or `transports` caused
  tracebacks. A `credential` that is not an object was ignored and is now `WAC-030`.
- The GitHub Action read only the first line of `artifacts`, never installed `[crypto]` for
  `verify-crypto: auto`, and overrode a stricter configuration file with its own `profile` and
  `fail-on` defaults.
- The README said that `jwt-audit` handles encrypted tokens (JWE), and gave PyPI installation
  commands for a package that is not on PyPI.

### Changed

- Usage errors exit `3`, like other input errors, instead of `2`, which means that findings exist.
- The action's `profile` and `fail-on` inputs are empty by default. With a configuration file that
  sets no `profile`, the action therefore uses `baseline` where it used `passkey` before.
- The release workflow checks the tag against the package version and creates the GitHub Release
  with `SHA256SUMS` first. Publishing to PyPI is a separate job that runs only when the repository
  variable `PYPI_PUBLISH` is `true`, or later by hand for an existing tag. Both upload only files
  built from the tag in the same run.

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
