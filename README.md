# webauthn-audit

`webauthn-audit` is an offline-first security auditor for WebAuthn and passkey
options, credential responses, and complete ceremonies. It correlates what a
relying party issued with what the browser and authenticator returned, parses
the signed binary evidence, optionally verifies cryptographic signatures and
attestation statements, and produces deterministic text, JSON, or SARIF.

It never contacts an origin, metadata service, or authenticator. Reports contain
lengths, flags, algorithm identifiers, and hashes where useful—not raw challenges,
credential IDs, signatures, user handles, public keys, or certificates.

> WebAuthn responses are untrusted input. This tool is an auditor, not a replacement
> for a conforming server-side WebAuthn verification library.

## What it audits

- creation and request options, including challenge entropy, RP IDs, origins,
  user handles, algorithms, timeouts, credential descriptors, authenticator
  selection, discoverability, user verification, hints, extensions, and attestation;
- registration and authentication responses serialized with
  `PublicKeyCredential.toJSON()` or the equivalent base64url representation;
- `clientDataJSON` type, challenge, origin, `crossOrigin`, `topOrigin`, and legacy fields;
- CBOR attestation objects and attestation format policy;
- authenticator data: RP-ID hash, UP/UV/BE/BS/AT/ED and reserved flags,
  signature counters, AAGUID, credential ID, COSE public key, and extension output;
- cross-artifact bindings: issued/returned challenge, offered/returned algorithm,
  `allowCredentials`, user handle, RP ID, origin, and previous signature counter;
- optional cryptographic verification (`webauthn-audit[crypto]`) for assertion
  signatures (`ES256`, `ES384`, `ES512`, `RS256`, `PS256`, `EdDSA`) and `packed`
  (self and `x5c`) / `fido-u2f` attestation statements;
- baseline suppression for gradual adoption and SARIF 2.1.0 for GitHub code scanning.

The catalog contains 49 stable rule IDs. Run `webauthn-audit rules` to list every
rule and its normative WebAuthn reference, or `webauthn-audit explain WAC-046`
(or `--explain WAC-046`) to inspect a rule's rationale, specification link, and
remediation.

## Install

Requires Python 3.10 or newer and has zero mandatory runtime dependencies on
Python 3.11+.

```bash
python -m pip install 'webauthn-audit @ git+https://github.com/Liam-G/webauthn-audit@v0.2.1'
webauthn-audit --version
```

To enable optional cryptographic signature and attestation verification:

```bash
python -m pip install 'webauthn-audit[crypto] @ git+https://github.com/Liam-G/webauthn-audit@v0.2.1'
```

## Quick start

Audit one or more standalone option/response objects:

```bash
webauthn-audit lint registration-options.json authentication-response.json
```

Audit a paired passkey ceremony and fail CI on medium or higher findings:

```bash
webauthn-audit lint ceremony.json \
  --profile passkey \
  --fail-on medium
```

Inspect any catalog rule from the CLI:

```bash
webauthn-audit explain WAC-046
webauthn-audit --explain WAC-003
webauthn-audit explain WAC-046 --format json
```

Create SARIF:

```bash
webauthn-audit lint ceremony.json \
  --config webauthn-audit.toml \
  --format sarif \
  --output webauthn-audit.sarif
```

Exit codes are `0` for clean/below threshold, `2` when findings meet the failure
threshold, and `3` for invalid usage, input, configuration, missing `[crypto]`
extra, or output errors.

## Optional cryptographic verification (`[crypto]`)

When the `[crypto]` extra is installed, `webauthn-audit` automatically verifies cryptographic proofs whenever the
required inputs are present:

- **Assertions (`WAC-046`)**: when `expected.credentialPublicKey` (base64url
  CBOR COSE key or JSON COSE key map) and `response.signature` are present,
  verifies the signature over `authenticatorData || SHA-256(clientDataJSON)` for
  `ES256` (-7, P-256), `ES384` (-35, P-384), `ES512` (-36, P-521), `RS256` (-257),
  `PS256` (-37), and `EdDSA` (-8, Ed25519). A `credentialPublicKey` outside
  `expected` is ignored, because the response could supply it.
- **Attestation (`WAC-047`)**: verifies `packed` (both self-attestation and `x5c`
  leaf signature, the certificate requirements of WebAuthn Level 3 §8.2.1, and
  chain signatures by CA certificates) and `fido-u2f`
  (`0x00 || rpIdHash || clientDataHash || credId || 0x04 || x || y`). A valid
  signature by a certificate outside its validity period is reported as `WAC-049`.

Control cryptographic verification explicitly via CLI flags or config:

```bash
# Require cryptographic verification: anything signed that is not verified is a finding
# (exits 3 with install hint if [crypto] is absent)
webauthn-audit lint ceremony.json --verify-crypto

# Disable cryptographic verification even if cryptography is installed
webauthn-audit lint ceremony.json --no-verify-crypto
```

Text output, JSON `observations.cryptoVerification` (under `observations.byArtifact`
when several artifacts are audited), and SARIF run properties state the outcome:

| Status | Meaning |
|---|---|
| `verified` | The signature is valid |
| `failed` | The signature, key, or certificate is invalid (`WAC-046`, `WAC-047`) |
| `unsupported` | This tool cannot verify the algorithm or attestation format |
| `skipped` | A required input, such as `expected.credentialPublicKey`, is missing or unusable |
| `unavailable` | The `[crypto]` extra is not installed |
| `disabled` | Turned off with `--no-verify-crypto` or `verify_crypto = false` |
| `not-applicable` | Nothing is signed: options only, or attestation format `none` |

By default `unsupported`, `skipped`, and `unavailable` are only stated. With
`--verify-crypto` or `verify_crypto = true` they are `WAC-048` findings.

A verified attestation certificate has `trustAnchor: "not-checked"`: the signature
matches the certificate in the response, but nothing shows who issued it.

## Paired ceremony format

Correlation checks require the issued options and returned credential together:

```json
{
  "creationOptions": {
    "publicKey": {
      "challenge": "base64url...",
      "rp": {"id": "login.example.com", "name": "Example"},
      "user": {"id": "opaque-base64url...", "name": "account", "displayName": "Account"},
      "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
      "authenticatorSelection": {
        "residentKey": "required",
        "userVerification": "required"
      },
      "attestation": "none"
    }
  },
  "credential": {
    "id": "base64url...",
    "rawId": "base64url...",
    "type": "public-key",
    "response": {
      "clientDataJSON": "base64url...",
      "attestationObject": "base64url..."
    },
    "clientExtensionResults": {}
  },
  "expected": {
    "rpId": "login.example.com",
    "origins": ["https://login.example.com"],
    "requireUserVerification": true
  }
}
```

For authentication use `requestOptions`, and optionally put `previousSignCount`,
the expected base64url `userHandle`, and the stored base64url CBOR
`credentialPublicKey` under `expected`.

Inputs should come from test systems or deliberately sanitized captures. Never
commit production ceremonies: public keys, credential IDs and attestation
certificates are not passwords, but they can still be identifying or operationally sensitive.

## Profiles

| Profile | Intended use | Defaults |
|---|---|---|
| `baseline` | General WebAuthn deployments | Standards violations and unsafe structures |
| `passkey` | Passwordless consumer sign-in | Requires UV and discoverable credentials |
| `high-assurance` | Enterprise or sensitive systems | Requires UV; fails CI from low severity |

Profiles are starting points, not claims of regulatory compliance. In particular,
attestation trust, account recovery, credential lifecycle, rate limiting, session
management, and risk response remain relying-party responsibilities.

## Configuration

```toml
[policy]
profile = "passkey"
rp_id = "login.example.com"
origins = ["https://login.example.com"]
require_user_verification = true
require_discoverable_credentials = true
allow_cross_origin = false
allow_related_origins = false
allowed_algorithms = [-7, -8, -257]
allowed_attestation_formats = ["none", "packed", "apple"]
previous_sign_count = 41
fail_on = "medium"
suppress = []
# verify_crypto = true  # optional: true, false, or omit for auto
```

Envelope `expected` values describe a particular ceremony and take precedence
over reusable policy values where appropriate.

Set `allow_related_origins=true` only after separately validating the RP's
`/.well-known/webauthn` response. A single envelope may instead set
`expected.relatedOriginsValidated=true` to record that external validation.

## Baselines

Save a JSON report, then report only new fingerprints:

```bash
webauthn-audit lint captures/ --format json --output baseline.json
webauthn-audit lint captures/ --baseline baseline.json
```

Fingerprints include the rule, artifact, JSON pointer, and normalized message.
Moving an artifact intentionally creates a new review item.

## CI

```yaml
permissions:
  contents: read
  security-events: write

- uses: actions/checkout@v4
- uses: Liam-G/webauthn-audit@v0.2.1
  with:
    artifacts: |
      tests/webauthn
      captures/ceremony.json
    config: "webauthn-audit.toml"
    verify-crypto: "true"
```

`profile` and `fail-on` override the configuration file, so leave them out when the
file should decide; a file without `profile` then uses `baseline`. With neither a
`config` nor a `profile` input, the action uses `passkey`.

The bundled composite action caches pip downloads, installs `webauthn-audit`
(including `[crypto]` unless `verify-crypto: "false"`), writes SARIF, and uploads it
via `github/codeql-action/upload-sarif@v4` when GitHub code scanning is available.
For forks or restricted repositories, run the CLI directly and upload the artifact
according to local policy.

## Security boundaries and intentional limitations

`webauthn-audit` validates captured structure, cross-artifact bindings, and
(when `[crypto]` is installed) assertion signatures and `packed`/`fido-u2f`
attestation cryptography. Version 0.2 still does not perform root CA trust-store
attestation chain validation, FIDO Metadata Service lookups, Public Suffix List
resolution, or browser automation. Those operations require external trust stores
or network/state boundaries and must not be silently approximated.

The RP-ID suffix check is deliberately conservative but cannot prove that a
suffix is registrable without a Public Suffix List. Browsers remain the final
authority during option processing; servers must still validate exact configured
RP IDs and origins.

## Webcracy Auth Audit Suite

`webauthn-audit` is part of the offline-first authentication security auditing
suite maintained by [Webcracy.ch](https://webcracy.ch):

- **[jwt-audit](https://github.com/Liam-G/jwt-audit)** — active and offline
  auditor for signed JWTs (JWS): token structure, algorithm confusion, key
  management, and claim validation. It does not process encrypted tokens (JWE);
- **[oidc-audit](https://github.com/Liam-G/oidc-audit)** — offline OpenID Connect
  and OAuth 2.0 discovery, metadata, flow, and ID token security auditor;
- **[webauthn-audit](https://github.com/Liam-G/webauthn-audit)** — offline
  WebAuthn and passkey ceremony auditor (this repository).

## References

- [Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/)
- [FIDO Alliance passkey deployment guidance](https://fidoalliance.org/passkeys/)
- [IANA COSE registry](https://www.iana.org/assignments/cose/cose.xhtml)
- [RFC 8949: CBOR](https://www.rfc-editor.org/rfc/rfc8949)
- [RFC 9052 and RFC 9053: COSE](https://www.rfc-editor.org/rfc/rfc9052)

See [the complete rule catalog](docs/RULES.md) and
[threat model](docs/THREAT_MODEL.md) for review boundaries and severity rationale.
Machine consumers can use the checked-in
[ceremony-envelope](schemas/ceremony-envelope.schema.json) and
[report](schemas/report.schema.json) JSON Schemas.

## Development

```bash
python -m pip install -e '.[dev,crypto]'
pytest
ruff check .
ruff format --check .
mypy src
```

Security-sensitive changes should include a positive fixture, a negative fixture,
and the exact normative reference that justifies the behavior.

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and the
[Code of Conduct](CODE_OF_CONDUCT.md) before opening a contribution.

## License

MIT
