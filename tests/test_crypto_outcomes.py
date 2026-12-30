"""Regression tests: what a cryptographic check may conclude, and that its outcome is visible."""

from __future__ import annotations

import datetime
import hashlib
import json
import random
from pathlib import Path
from typing import Any

import pytest

from webauthn_audit import crypto
from webauthn_audit.audit import Auditor, audit_files
from webauthn_audit.cli import main
from webauthn_audit.crypto import (
    COSE_ES256,
    COSE_PS256,
    is_crypto_available,
    parse_cose_key_input,
    verify_assertion_signature,
    verify_fido_u2f_attestation,
    verify_packed_attestation,
)
from webauthn_audit.models import AuditResult, Policy
from webauthn_audit.reporting import render_sarif, render_text

from .helpers import CREDENTIAL_ID, RP_ID, authentication_envelope, b64, registration_envelope
from .test_crypto import (
    _generate_key_and_signer,
    _registration_with_attestation,
    _signed_assertion_envelope,
)

requires_crypto = pytest.mark.skipif(
    not is_crypto_available(), reason="optional 'cryptography' package not installed"
)
AAGUID = bytes(range(16))
CLIENT_DATA = b'{"type":"webauthn.create"}'
RP_HASH = hashlib.sha256(RP_ID.encode()).digest()
REQUIRED = Policy(verify_crypto=True)
SUBJECT = {"C": "CH", "O": "Webcracy Test", "OU": "Authenticator Attestation", "CN": "Leaf"}


def make_cert(
    key: Any,
    issuer_key: Any = None,
    *,
    subject: dict[str, str] | None = None,
    issuer: dict[str, str] | None = None,
    ca: bool = False,
    aaguid_critical: bool | None = False,
    days: tuple[int, int] = (-1, 30),
) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    oids = {
        "C": NameOID.COUNTRY_NAME,
        "O": NameOID.ORGANIZATION_NAME,
        "OU": NameOID.ORGANIZATIONAL_UNIT_NAME,
        "CN": NameOID.COMMON_NAME,
    }

    def name(parts: dict[str, str]) -> x509.Name:
        return x509.Name([x509.NameAttribute(oids[part], text) for part, text in parts.items()])

    subject = SUBJECT if subject is None else subject
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(name(subject if issuer is None else issuer))
        .public_key(key.public_key())
        .serial_number(5)
        .not_valid_before(now + datetime.timedelta(days=days[0]))
        .not_valid_after(now + datetime.timedelta(days=days[1]))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if aaguid_critical is not None:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(crypto.FIDO_AAGUID_OID), b"\x04\x10" + AAGUID
            ),
            critical=aaguid_critical,
        )
    signed = builder.sign(issuer_key or key, hashes.SHA256())
    return bytes(signed.public_bytes(serialization.Encoding.DER))


def p256() -> Any:
    from cryptography.hazmat.primitives.asymmetric import ec

    return ec.generate_private_key(ec.SECP256R1())


def ecdsa(key: Any, data: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    return bytes(key.sign(data, ec.ECDSA(hashes.SHA256())))


def packed(key: Any, chain: list[bytes], *, signature: bytes | None = None) -> Any:
    signed = b"authenticator-data" + hashlib.sha256(CLIENT_DATA).digest()
    statement = {
        "alg": COSE_ES256,
        "sig": ecdsa(key, signed) if signature is None else signature,
        "x5c": chain,
    }
    return verify_packed_attestation(
        statement, b"authenticator-data", CLIENT_DATA, None, aaguid=AAGUID
    )


def packed_envelope(key: Any, chain: list[bytes]) -> dict[str, Any]:
    cose_key, _ = _generate_key_and_signer(COSE_ES256)
    _, auth_data, client_data = _registration_with_attestation(
        "packed", {}, cose_key, aaguid=AAGUID
    )
    signature = ecdsa(key, auth_data + hashlib.sha256(client_data).digest())
    envelope, _, _ = _registration_with_attestation(
        "packed",
        {"alg": COSE_ES256, "sig": signature, "x5c": chain},
        cose_key,
        aaguid=AAGUID,
        client_data_raw=client_data,
    )
    return envelope


def ids(result: AuditResult) -> set[str]:
    return {finding.rule.id for finding in result.findings}


# --- finding 7: a hostile certificate is a failed check, not a crash ------------------------------


@requires_crypto
@pytest.mark.filterwarnings("ignore:Parsed a")
def test_hostile_certificates_never_raise(tmp_path: Path) -> None:
    key = p256()
    good = make_cert(key)
    version = good.replace(bytes.fromhex("a003020102"), bytes.fromhex("a003020107"), 1)
    curve = good.replace(
        bytes.fromhex("06082a8648ce3d030107"), bytes.fromhex("06082a8648ce3d030177")
    )
    assert good not in (version, curve)
    assert packed(key, [good]).status == "verified"
    mutations = [version, curve]
    source = random.Random(7)  # noqa: S311 - reproducible mutations, not a secret
    for _ in range(600):
        mutated = bytearray(good)
        mutated[source.randrange(len(good))] = source.randrange(256)
        mutations.append(bytes(mutated))
    cose_key, _ = _generate_key_and_signer(COSE_ES256)
    for der in mutations:
        assert packed(key, [der]).status in {"verified", "failed"}
        assert packed(key, [good, der]).status in {"verified", "failed"}
        outcome = verify_fido_u2f_attestation(
            {"sig": b"s", "x5c": [der]}, RP_HASH, CREDENTIAL_ID, cose_key, CLIENT_DATA
        )
        assert outcome.status == "failed"
    failed = packed(key, [version])
    assert (failed.status, failed.algorithm, failed.mode) == ("failed", COSE_ES256, "packed-x5c")

    # One hostile artifact must not hide the results of the others.
    paths = []
    for name, chain in (("a.json", [version]), ("b.json", [good])):
        paths.append(tmp_path / name)
        paths[-1].write_text(json.dumps(packed_envelope(key, chain)), encoding="utf-8")
    result = audit_files(paths, REQUIRED)
    assert [f.location.artifact for f in result.findings if f.rule.id == "WAC-047"] == [
        str(paths[0])
    ]


# --- finding 10: WebAuthn Level 3 §8.2.1 certificate requirements ---------------------------------


@requires_crypto
@pytest.mark.parametrize("missing", ["C", "O", "OU", "CN"])
def test_packed_certificate_subject_must_be_complete(missing: str) -> None:
    key = p256()
    subject = {part: text for part, text in SUBJECT.items() if part != missing}
    outcome = packed(key, [make_cert(key, subject=subject)])
    assert outcome.status == "failed"
    assert outcome.detail.endswith(f"subject lacks {missing}")


@requires_crypto
def test_packed_certificate_subject_ou_is_a_fixed_string() -> None:
    key = p256()
    outcome = packed(key, [make_cert(key, subject={**SUBJECT, "OU": "Something else"})])
    assert outcome.status == "failed"
    assert "'Authenticator Attestation'" in outcome.detail


@requires_crypto
def test_packed_aaguid_extension_must_not_be_critical() -> None:
    key = p256()
    outcome = packed(key, [make_cert(key, aaguid_critical=True)])
    assert outcome.status == "failed"
    assert "critical" in outcome.detail


@requires_crypto
@pytest.mark.parametrize(("issuer_is_ca", "expected"), [(True, "verified"), (False, "failed")])
def test_packed_issuer_must_be_a_ca(issuer_is_ca: bool, expected: str) -> None:
    leaf_key, issuer_key = p256(), p256()
    issuer = {**SUBJECT, "CN": "Issuer"}
    chain = [
        make_cert(leaf_key, issuer_key, issuer=issuer),
        make_cert(issuer_key, subject=issuer, ca=issuer_is_ca, aaguid_critical=None),
    ]
    assert packed(leaf_key, chain).status == expected


# --- finding 11: the signature decides; expiry is a separate, low finding -------------------------


@requires_crypto
@pytest.mark.parametrize(
    ("days", "expected"), [((-10, -1), "expired"), ((10, 20), "not yet valid")]
)
def test_certificate_validity_period_is_a_low_finding(days: tuple[int, int], expected: str) -> None:
    key = p256()
    result = Auditor(REQUIRED).audit(packed_envelope(key, [make_cert(key, days=days)]))
    assert ids(result) == {"WAC-042", "WAC-049"}
    review = next(finding for finding in result.findings if finding.rule.id == "WAC-049")
    assert review.rule.severity.name == "LOW"
    assert expected in review.message
    assert result.observations["cryptoVerification"]["status"] == "verified"


@requires_crypto
def test_expired_certificate_does_not_hide_a_bad_signature() -> None:
    key = p256()
    outcome = packed(key, [make_cert(key, days=(-10, -1))], signature=ecdsa(key, b"other"))
    assert outcome.status == "failed"
    assert "signature" in outcome.detail


@requires_crypto
def test_expired_fido_u2f_certificate_still_verifies() -> None:
    key = p256()
    cose_key, _ = _generate_key_and_signer(COSE_ES256)
    signed = (
        b"\x00"
        + RP_HASH
        + hashlib.sha256(CLIENT_DATA).digest()
        + CREDENTIAL_ID
        + b"\x04"
        + cose_key[-2]
        + cose_key[-3]
    )
    statement = {"sig": ecdsa(key, signed), "x5c": [make_cert(key, days=(-10, -1))]}
    outcome = verify_fido_u2f_attestation(statement, RP_HASH, CREDENTIAL_ID, cose_key, CLIENT_DATA)
    assert outcome.status == "verified"
    assert any("expired" in note for note in outcome.notes)


# --- finding 12: PS256 uses a salt as long as the hash (RFC 8230 §2) ------------------------------


@requires_crypto
@pytest.mark.parametrize(("salt", "expected"), [(32, "verified"), (20, "failed"), (0, "failed")])
def test_ps256_salt_length(salt: int, expected: str) -> None:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()
    cose_key = {1: 3, 3: COSE_PS256, -1: numbers.n.to_bytes(256, "big"), -2: b"\x01\x00\x01"}
    signature = key.sign(
        b"auth" + hashlib.sha256(CLIENT_DATA).digest(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=salt),
        hashes.SHA256(),
    )
    assert verify_assertion_signature(cose_key, b"auth", CLIENT_DATA, signature).status == expected


# --- finding 14: the key must come from trusted input ---------------------------------------------


@requires_crypto
def test_key_supplied_next_to_the_response_is_not_trusted() -> None:
    envelope, _ = _signed_assertion_envelope(COSE_ES256, top_level_key=True)
    result = Auditor(Policy.for_profile("passkey")).audit(envelope)
    assert result.findings == []
    observation = result.observations["cryptoVerification"]
    assert observation["status"] == "skipped"
    assert "top-level credentialPublicKey" in observation["detail"]
    assert "WAC-048" in ids(Auditor(REQUIRED).audit(envelope))

    bare = {**envelope["credential"], "credentialPublicKey": envelope["credentialPublicKey"]}
    assert Auditor(REQUIRED).audit(bare).observations["cryptoVerification"]["status"] == "skipped"


# --- finding 4: required verification that did not happen is a finding ----------------------------


def unverifiable_artifacts() -> dict[str, dict[str, Any]]:
    cases: dict[str, dict[str, Any]] = {"assertion without key": authentication_envelope()}

    unsupported, _ = _signed_assertion_envelope(COSE_ES256, key_as_json_map=True)
    unsupported["expected"]["credentialPublicKey"]["3"] = -53
    cases["unsupported algorithm"] = unsupported

    for label, key in (("undecodable key", "***"), ("superscript label", {"\u00b2": 1, "1": 2})):
        cases[label], _ = _signed_assertion_envelope(COSE_ES256)
        cases[label]["expected"]["credentialPublicKey"] = key

    for field in ("signature", "clientDataJSON", "authenticatorData"):
        cases[f"broken {field}"], _ = _signed_assertion_envelope(COSE_ES256)
        cases[f"broken {field}"]["credential"]["response"][field] = "***"

    cose_key, _ = _generate_key_and_signer(COSE_ES256)
    certificate = {"sig": b"s", "x5c": [b"c"]}
    for fmt, statement in (
        ("tpm", {"ver": "2.0", "alg": -7, **certificate, "certInfo": b"i", "pubArea": b"p"}),
        ("android-key", {"alg": -7, **certificate}),
        ("android-safetynet", {"ver": "1", "response": b"r"}),
        ("apple", {"x5c": [b"c"]}),
        ("compound", {}),
        ("acme", {}),
        ("packed", {"alg": -7}),
    ):
        cases[f"{fmt} attestation"], _, _ = _registration_with_attestation(fmt, statement, cose_key)

    for label, credential in (("unknown response", {"response": {}}), ("not an object", "x")):
        cases[label] = {**authentication_envelope(), "credential": credential}
    return cases


@requires_crypto
def test_required_verification_never_ends_clean() -> None:
    for label, envelope in unverifiable_artifacts().items():
        result = Auditor(REQUIRED).audit(envelope)
        assert ids(result) & {"WAC-046", "WAC-048"}, label
        assert result.observations["cryptoVerification"]["status"] != "verified", label
        assert result.observations["cryptoVerification"]["detail"], label
        automatic = Auditor(Policy()).audit(envelope)
        assert "WAC-048" not in ids(automatic), label


@requires_crypto
def test_nothing_to_verify_is_not_a_finding() -> None:
    options_only = {"publicKey": registration_envelope()["creationOptions"]["publicKey"]}
    for artifact in (registration_envelope(), options_only):
        result = Auditor(REQUIRED).audit(artifact)
        assert "WAC-048" not in ids(result)
        assert result.observations["cryptoVerification"]["status"] == "not-applicable"


@requires_crypto
def test_cli_fails_when_required_verification_did_not_happen(tmp_path: Path, capsys: Any) -> None:
    artifact = tmp_path / "assertion.json"
    artifact.write_text(json.dumps(authentication_envelope()), encoding="utf-8")
    arguments = ["lint", str(artifact), "--profile", "passkey"]
    assert main(arguments) == 0
    assert "skipped" in capsys.readouterr().out
    assert main([*arguments, "--verify-crypto"]) == 2
    assert "WAC-048" in capsys.readouterr().out


@requires_crypto
def test_trust_anchor_is_reported_as_not_checked() -> None:
    key = p256()
    result = Auditor(Policy()).audit(packed_envelope(key, [make_cert(key)]))
    assert result.observations["cryptoVerification"]["status"] == "verified"
    assert result.observations["cryptoVerification"]["trustAnchor"] == "not-checked"
    assertion, _ = _signed_assertion_envelope(COSE_ES256)
    verified = Auditor(Policy()).audit(assertion)
    assert "trustAnchor" not in verified.observations["cryptoVerification"]


@requires_crypto
def test_outcomes_are_visible_for_every_artifact_and_format(tmp_path: Path) -> None:
    signed, _ = _signed_assertion_envelope(COSE_ES256)
    paths = [tmp_path / "signed.json", tmp_path / "no-key.json"]
    for path, envelope in zip(paths, (signed, authentication_envelope()), strict=True):
        path.write_text(json.dumps(envelope), encoding="utf-8")
    result = audit_files(paths, Policy())
    by_artifact = result.observations["byArtifact"]
    statuses = {path: item["cryptoVerification"]["status"] for path, item in by_artifact.items()}
    assert statuses == {str(paths[0]): "verified", str(paths[1]): "skipped"}
    assert "Cryptographic verification: 1 skipped, 1 verified" in render_text(result, Policy())
    properties = json.loads(render_sarif(result, Policy()))["runs"][0]["properties"]
    assert properties["cryptoVerification"] == {
        path: item["cryptoVerification"] for path, item in by_artifact.items()
    }

    single = audit_files(paths[1:], Policy())
    assert single.observations["cryptoVerification"]["status"] == "skipped"
    assert "Cryptographic verification: skipped (" in render_text(single, Policy())
    assert (
        str(paths[1])
        in json.loads(render_sarif(single, Policy()))["runs"][0]["properties"]["cryptoVerification"]
    )


@pytest.mark.parametrize("label", ["\u00b2", "\u0661", "01", "--1", "1" * 5000])
def test_only_canonical_integers_become_cose_labels(label: str) -> None:
    assert parse_cose_key_input({label: b64(b"x"), "1": 2, "-1": 1}) == {
        label: b64(b"x"),
        1: 2,
        -1: 1,
    }
