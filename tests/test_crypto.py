from __future__ import annotations

import datetime
import hashlib
import json
from typing import Any

import pytest

from webauthn_audit import crypto
from webauthn_audit.audit import Auditor
from webauthn_audit.cbor import CBORError
from webauthn_audit.cli import main
from webauthn_audit.codec import DecodeError
from webauthn_audit.crypto import (
    COSE_EDDSA,
    COSE_ES256,
    COSE_ES384,
    COSE_ES512,
    COSE_PS256,
    COSE_RS256,
    CryptoUnavailableError,
    is_crypto_available,
    parse_cose_key_input,
    verify_assertion_signature,
    verify_fido_u2f_attestation,
    verify_packed_attestation,
)
from webauthn_audit.models import Policy

from .helpers import (
    CHALLENGE,
    CREDENTIAL_ID,
    ORIGIN,
    RP_ID,
    USER_HANDLE,
    authentication_envelope,
    b64,
    cbor,
    registration_envelope,
)

requires_crypto = pytest.mark.skipif(
    not is_crypto_available(),
    reason="optional 'cryptography' package not installed",
)


def _int_to_bytes(value: int, length: int | None = None) -> bytes:
    size = length if length is not None else max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(size, "big")


def _generate_key_and_signer(alg: int) -> tuple[dict[Any, Any], Any]:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

    if alg == COSE_ES256:
        priv = ec.generate_private_key(ec.SECP256R1())
        nums = priv.public_key().public_numbers()
        cose = {
            1: 2,
            3: COSE_ES256,
            -1: 1,
            -2: _int_to_bytes(nums.x, 32),
            -3: _int_to_bytes(nums.y, 32),
        }
        return cose, lambda data: priv.sign(data, ec.ECDSA(hashes.SHA256()))
    if alg == COSE_ES384:
        priv = ec.generate_private_key(ec.SECP384R1())
        nums = priv.public_key().public_numbers()
        cose = {
            1: 2,
            3: COSE_ES384,
            -1: 2,
            -2: _int_to_bytes(nums.x, 48),
            -3: _int_to_bytes(nums.y, 48),
        }
        return cose, lambda data: priv.sign(data, ec.ECDSA(hashes.SHA384()))
    if alg == COSE_ES512:
        priv = ec.generate_private_key(ec.SECP521R1())
        nums = priv.public_key().public_numbers()
        cose = {
            1: 2,
            3: COSE_ES512,
            -1: 3,
            -2: _int_to_bytes(nums.x, 66),
            -3: _int_to_bytes(nums.y, 66),
        }
        return cose, lambda data: priv.sign(data, ec.ECDSA(hashes.SHA512()))
    if alg == COSE_RS256:
        priv_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums_rsa = priv_rsa.public_key().public_numbers()
        cose = {1: 3, 3: COSE_RS256, -1: _int_to_bytes(nums_rsa.n), -2: _int_to_bytes(nums_rsa.e)}
        return cose, lambda data: priv_rsa.sign(data, padding.PKCS1v15(), hashes.SHA256())
    if alg == COSE_PS256:
        priv_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums_rsa = priv_rsa.public_key().public_numbers()
        cose = {1: 3, 3: COSE_PS256, -1: _int_to_bytes(nums_rsa.n), -2: _int_to_bytes(nums_rsa.e)}
        return cose, lambda data: priv_rsa.sign(
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )
    if alg == COSE_EDDSA:
        priv_ed = ed25519.Ed25519PrivateKey.generate()
        raw_pub = priv_ed.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        cose = {1: 1, 3: COSE_EDDSA, -1: 6, -2: raw_pub}
        return cose, lambda data: priv_ed.sign(data)
    raise ValueError(f"unsupported test alg: {alg}")


def _signed_assertion_envelope(
    alg: int, *, key_as_json_map: bool = False, top_level_key: bool = False
) -> tuple[dict[str, Any], dict[Any, Any]]:
    cose_key, sign = _generate_key_and_signer(alg)
    env = authentication_envelope()
    client_data_raw = json.dumps(
        {
            "type": "webauthn.get",
            "challenge": b64(CHALLENGE),
            "origin": ORIGIN,
            "crossOrigin": False,
        },
        separators=(",", ":"),
    ).encode()
    auth_data_raw = hashlib.sha256(RP_ID.encode()).digest() + bytes([0x1D]) + (8).to_bytes(4, "big")
    signature = sign(auth_data_raw + hashlib.sha256(client_data_raw).digest())
    env["credential"]["response"]["clientDataJSON"] = b64(client_data_raw)
    env["credential"]["response"]["authenticatorData"] = b64(auth_data_raw)
    env["credential"]["response"]["signature"] = b64(signature)
    if key_as_json_map:
        encoded_key: Any = {
            str(k): b64(v) if isinstance(v, bytes) else v for k, v in cose_key.items()
        }
    else:
        encoded_key = b64(cbor(cose_key))
    if top_level_key:
        env["credentialPublicKey"] = encoded_key
    else:
        env["expected"]["credentialPublicKey"] = encoded_key
    return env, cose_key


def _make_x509_cert(
    subject_key: Any,
    issuer_key: Any | None = None,
    *,
    subject_cn: str = "Test Authenticator",
    issuer_cn: str | None = None,
    is_ca: bool = False,
    include_bc: bool = True,
    aaguid: bytes | None = None,
    days_before: int = 1,
    days_after: int = 30,
) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    signer = issuer_key or subject_key
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "CH"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Webcracy Test"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
            x509.NameAttribute(NameOID.COMMON_NAME, subject_cn),
        ]
    )
    issuer = (
        subject
        if issuer_cn is None
        else x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "CH"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Webcracy Test"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
                x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn),
            ]
        )
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=days_before))
        .not_valid_after(now + datetime.timedelta(days=days_after))
    )
    if include_bc:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=None), critical=True
        )
    if aaguid is not None:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(crypto.FIDO_AAGUID_OID),
                b"\x04\x10" + aaguid,
            ),
            critical=False,
        )
    cert = builder.sign(private_key=signer, algorithm=hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def _registration_with_attestation(
    fmt: str,
    att_stmt: dict[Any, Any],
    cose_key: dict[Any, Any],
    *,
    aaguid: bytes = bytes(16),
    client_data_raw: bytes | None = None,
) -> tuple[dict[str, Any], bytes, bytes]:
    env = registration_envelope()
    cd_raw = (
        client_data_raw
        if client_data_raw is not None
        else json.dumps(
            {
                "type": "webauthn.create",
                "challenge": b64(CHALLENGE),
                "origin": ORIGIN,
                "crossOrigin": False,
            },
            separators=(",", ":"),
        ).encode()
    )
    auth_data = (
        hashlib.sha256(RP_ID.encode()).digest()
        + bytes([0x5D])
        + (0).to_bytes(4, "big")
        + aaguid
        + len(CREDENTIAL_ID).to_bytes(2, "big")
        + CREDENTIAL_ID
        + cbor(cose_key)
    )
    attestation = cbor({"fmt": fmt, "attStmt": att_stmt, "authData": auth_data})
    env["creationOptions"]["publicKey"]["pubKeyCredParams"] = [
        {"type": "public-key", "alg": cose_key[3]}
    ]
    env["credential"]["response"]["clientDataJSON"] = b64(cd_raw)
    env["credential"]["response"]["attestationObject"] = b64(attestation)
    return env, auth_data, cd_raw


@requires_crypto
@pytest.mark.parametrize(
    "alg",
    [COSE_ES256, COSE_ES384, COSE_ES512, COSE_RS256, COSE_PS256, COSE_EDDSA],
)
def test_assertion_signature_verification_all_algorithms(alg: int) -> None:
    env, _ = _signed_assertion_envelope(alg)
    result = Auditor(Policy.for_profile("passkey")).audit(env)
    assert result.findings == []
    assert result.observations["cryptoVerification"]["status"] == "verified"
    assert result.observations["cryptoVerification"]["algorithm"] == alg


@requires_crypto
def test_assertion_key_formats_and_tampered_signature() -> None:
    env_map, _ = _signed_assertion_envelope(COSE_ES256, key_as_json_map=True)
    result_map = Auditor(Policy.for_profile("passkey")).audit(env_map)
    assert result_map.findings == []
    assert result_map.observations["cryptoVerification"]["status"] == "verified"

    env_top, _ = _signed_assertion_envelope(COSE_EDDSA, top_level_key=True)
    result_top = Auditor(Policy.for_profile("passkey")).audit(env_top)
    assert result_top.findings == []
    assert result_top.observations["cryptoVerification"]["status"] == "verified"

    # Tamper with signature bytes
    tampered = dict(env_map)
    sig_bytes = bytearray(b"\x30" + b"\x11" * 63)
    tampered["credential"] = json.loads(json.dumps(env_map["credential"]))
    tampered["credential"]["response"]["signature"] = b64(bytes(sig_bytes))
    res = Auditor(Policy.for_profile("passkey")).audit(tampered)
    assert {f.rule.id for f in res.findings} == {"WAC-046"}
    assert res.observations["cryptoVerification"]["status"] == "failed"


@requires_crypto
def test_assertion_tampered_client_data_or_malformed_key() -> None:
    env, _ = _signed_assertion_envelope(COSE_ES256)
    # Modify clientDataJSON slightly (adding whitespace) while keeping challenge/origin valid
    modified_cd = json.dumps(
        {
            "type": "webauthn.get",
            "challenge": b64(CHALLENGE),
            "origin": ORIGIN,
            "crossOrigin": False,
        },
        indent=2,
    ).encode()
    env["credential"]["response"]["clientDataJSON"] = b64(modified_cd)
    res = Auditor(Policy.for_profile("passkey")).audit(env)
    assert "WAC-046" in {f.rule.id for f in res.findings}

    bad_key_env = authentication_envelope()
    bad_key_env["expected"]["credentialPublicKey"] = "***not-b64***"
    res_bad = Auditor(Policy.for_profile("passkey")).audit(bad_key_env)
    assert "WAC-001" in {f.rule.id for f in res_bad.findings}


@requires_crypto
def test_packed_self_attestation_valid_and_invalid() -> None:
    cose_key, sign = _generate_key_and_signer(COSE_ES256)
    placeholder_env, auth_data, cd_raw = _registration_with_attestation(
        "packed", {"alg": COSE_ES256, "sig": b"x" * 64}, cose_key
    )
    sig = sign(auth_data + hashlib.sha256(cd_raw).digest())
    env, _, _ = _registration_with_attestation(
        "packed", {"alg": COSE_ES256, "sig": sig}, cose_key, client_data_raw=cd_raw
    )
    result = Auditor(Policy.for_profile("passkey")).audit(env)
    assert {f.rule.id for f in result.findings} == {"WAC-042"}
    assert result.observations["cryptoVerification"]["status"] == "verified"
    assert result.observations["cryptoVerification"]["mode"] == "packed-self"

    # Tampered signature fails with WAC-047
    bad_sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
    bad_env, _, _ = _registration_with_attestation(
        "packed", {"alg": COSE_ES256, "sig": bad_sig}, cose_key, client_data_raw=cd_raw
    )
    bad_res = Auditor(Policy.for_profile("passkey")).audit(bad_env)
    assert "WAC-047" in {f.rule.id for f in bad_res.findings}

    # Algorithm mismatch between attStmt.alg and credentialPublicKey.alg fails
    mismatch_env, _, _ = _registration_with_attestation(
        "packed", {"alg": COSE_RS256, "sig": sig}, cose_key, client_data_raw=cd_raw
    )
    mismatch_res = Auditor(Policy.for_profile("passkey")).audit(mismatch_env)
    assert "WAC-047" in {f.rule.id for f in mismatch_res.findings}
    assert placeholder_env is not None


@requires_crypto
def test_packed_x5c_attestation_valid_chain_and_failures() -> None:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    cose_key, _ = _generate_key_and_signer(COSE_ES256)
    aaguid = bytes(range(16))
    ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    ca_der = _make_x509_cert(ca_key, subject_cn="Test Root CA", is_ca=True)
    leaf_der = _make_x509_cert(
        leaf_key,
        issuer_key=ca_key,
        subject_cn="Test Authenticator",
        issuer_cn="Test Root CA",
        is_ca=False,
        aaguid=aaguid,
    )
    _, auth_data, cd_raw = _registration_with_attestation(
        "packed",
        {"alg": COSE_ES256, "sig": b"x" * 64, "x5c": [leaf_der, ca_der]},
        cose_key,
        aaguid=aaguid,
    )
    sig = leaf_key.sign(auth_data + hashlib.sha256(cd_raw).digest(), ec.ECDSA(hashes.SHA256()))
    env, _, _ = _registration_with_attestation(
        "packed",
        {"alg": COSE_ES256, "sig": sig, "x5c": [leaf_der, ca_der]},
        cose_key,
        aaguid=aaguid,
        client_data_raw=cd_raw,
    )
    res = Auditor(Policy.for_profile("passkey")).audit(env)
    assert {f.rule.id for f in res.findings} == {"WAC-042"}
    assert res.observations["cryptoVerification"]["status"] == "verified"
    assert res.observations["cryptoVerification"]["mode"] == "packed-x5c"

    # Expired leaf certificate -> WAC-047
    expired_der = _make_x509_cert(leaf_key, days_before=10, days_after=-1, aaguid=aaguid)
    exp_env, _, _ = _registration_with_attestation(
        "packed",
        {"alg": COSE_ES256, "sig": sig, "x5c": [expired_der]},
        cose_key,
        aaguid=aaguid,
        client_data_raw=cd_raw,
    )
    assert "WAC-047" in {
        f.rule.id for f in Auditor(Policy.for_profile("passkey")).audit(exp_env).findings
    }

    # Leaf certificate with CA=true -> WAC-047
    ca_leaf_der = _make_x509_cert(leaf_key, is_ca=True, aaguid=aaguid)
    ca_env, _, _ = _registration_with_attestation(
        "packed",
        {"alg": COSE_ES256, "sig": sig, "x5c": [ca_leaf_der]},
        cose_key,
        aaguid=aaguid,
        client_data_raw=cd_raw,
    )
    assert "WAC-047" in {
        f.rule.id for f in Auditor(Policy.for_profile("passkey")).audit(ca_env).findings
    }

    # Mismatched AAGUID extension -> WAC-047
    wrong_aaguid_der = _make_x509_cert(leaf_key, is_ca=False, aaguid=b"\xff" * 16)
    aaguid_env, _, _ = _registration_with_attestation(
        "packed",
        {"alg": COSE_ES256, "sig": sig, "x5c": [wrong_aaguid_der]},
        cose_key,
        aaguid=aaguid,
        client_data_raw=cd_raw,
    )
    assert "WAC-047" in {
        f.rule.id for f in Auditor(Policy.for_profile("passkey")).audit(aaguid_env).findings
    }

    # Missing BasicConstraints -> WAC-047
    no_bc_der = _make_x509_cert(leaf_key, include_bc=False)
    no_bc_res = verify_packed_attestation(
        {"alg": COSE_ES256, "sig": sig, "x5c": [no_bc_der]}, auth_data, cd_raw, cose_key
    )
    assert no_bc_res.status == "failed"

    # Broken certificate chain -> WAC-047
    unrelated_ca = _make_x509_cert(ec.generate_private_key(ec.SECP256R1()), is_ca=True)
    broken_res = verify_packed_attestation(
        {"alg": COSE_ES256, "sig": sig, "x5c": [leaf_der, unrelated_ca]},
        auth_data,
        cd_raw,
        cose_key,
        aaguid=aaguid,
    )
    assert broken_res.status == "failed"


@requires_crypto
def test_fido_u2f_attestation_valid_and_invalid() -> None:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    cose_key, _ = _generate_key_and_signer(COSE_ES256)
    att_key = ec.generate_private_key(ec.SECP256R1())
    att_der = _make_x509_cert(att_key, is_ca=False)
    cd_raw = json.dumps(
        {
            "type": "webauthn.create",
            "challenge": b64(CHALLENGE),
            "origin": ORIGIN,
            "crossOrigin": False,
        },
        separators=(",", ":"),
    ).encode()
    rp_id_hash = hashlib.sha256(RP_ID.encode()).digest()
    verification_data = (
        b"\x00"
        + rp_id_hash
        + hashlib.sha256(cd_raw).digest()
        + CREDENTIAL_ID
        + b"\x04"
        + cose_key[-2]
        + cose_key[-3]
    )
    sig = att_key.sign(verification_data, ec.ECDSA(hashes.SHA256()))
    env, _, _ = _registration_with_attestation(
        "fido-u2f", {"sig": sig, "x5c": [att_der]}, cose_key, client_data_raw=cd_raw
    )
    res = Auditor(Policy.for_profile("passkey")).audit(env)
    assert {f.rule.id for f in res.findings} == {"WAC-042"}
    assert res.observations["cryptoVerification"]["status"] == "verified"
    assert res.observations["cryptoVerification"]["mode"] == "fido-u2f"

    # Tampered signature -> WAC-047
    tampered_sig = bytes([sig[0] ^ 0x01]) + sig[1:]
    bad_env, _, _ = _registration_with_attestation(
        "fido-u2f", {"sig": tampered_sig, "x5c": [att_der]}, cose_key, client_data_raw=cd_raw
    )
    bad_res = Auditor(Policy.for_profile("passkey")).audit(bad_env)
    assert "WAC-047" in {f.rule.id for f in bad_res.findings}

    # Wrong curve certificate (P-384) -> failed
    p384_der = _make_x509_cert(ec.generate_private_key(ec.SECP384R1()), is_ca=False)
    wrong_curve = verify_fido_u2f_attestation(
        {"sig": sig, "x5c": [p384_der]}, rp_id_hash, CREDENTIAL_ID, cose_key, cd_raw
    )
    assert wrong_curve.status == "failed"


@requires_crypto
def test_crypto_edge_cases_and_unsupported_algorithm() -> None:
    from cryptography.hazmat.primitives.asymmetric import ec

    res_unsup = verify_assertion_signature({1: 2, 3: -999}, b"auth", b"client", b"sig")
    assert res_unsup.status == "unsupported"

    res_no_alg = verify_assertion_signature({1: 2}, b"auth", b"client", b"sig")
    assert res_no_alg.status == "failed"

    res_bad_kty = verify_assertion_signature({1: 99, 3: COSE_ES256}, b"auth", b"client", b"sig")
    assert res_bad_kty.status == "failed"

    res_bad_ec = verify_assertion_signature(
        {1: 2, 3: COSE_ES256, -1: 1, -2: b"\x00" * 32, -3: b"\x00" * 32},
        b"auth",
        b"client",
        b"sig",
    )
    assert res_bad_ec.status == "failed"

    # Key-type / algorithm mismatches and malformed COSE key branches
    es256_key, _ = _generate_key_and_signer(COSE_ES256)
    es384_key, _ = _generate_key_and_signer(COSE_ES384)
    rsa_key, _ = _generate_key_and_signer(COSE_RS256)
    ed_key, _ = _generate_key_and_signer(COSE_EDDSA)

    # Wrong curve for ES256 (P-384 key labeled ES256)
    wrong_curve_key = dict(es384_key)
    wrong_curve_key[3] = COSE_ES256
    assert verify_assertion_signature(wrong_curve_key, b"a", b"c", b"s").status == "failed"

    # RSA key labeled ES256, EC key labeled RS256, EC key labeled PS256, EC key labeled EdDSA
    for key_src, bad_alg in [
        (rsa_key, COSE_ES256),
        (es256_key, COSE_RS256),
        (es256_key, COSE_PS256),
        (es256_key, COSE_EDDSA),
    ]:
        mismatched = dict(key_src)
        mismatched[3] = bad_alg
        assert verify_assertion_signature(mismatched, b"a", b"c", b"s").status == "failed"

    # Malformed COSE keys (missing fields / bad lengths / unsupported curves)
    for bad_cose in [
        {3: COSE_ES256},
        {1: 2, 3: COSE_ES256},
        {1: 2, 3: COSE_ES256, -1: 99, -2: b"x" * 32, -3: b"y" * 32},
        {1: 2, 3: COSE_ES256, -1: 1, -2: "not-bytes", -3: b"y" * 32},
        {1: 2, 3: COSE_ES256, -1: 1, -2: b"short", -3: b"y" * 32},
        {1: 3, 3: COSE_RS256, -1: b"", -2: b"\x01\x00\x01"},
        {1: 3, 3: COSE_RS256, -1: b"\x01", -2: b"\x01"},
        {1: 1, 3: COSE_EDDSA, -1: 7, -2: b"x" * 57},
        {1: 1, 3: COSE_EDDSA, -1: 6, -2: b"short"},
    ]:
        assert verify_assertion_signature(bad_cose, b"a", b"c", b"s").status == "failed"

    # parse_cose_key_input variants and errors
    assert parse_cose_key_input(cbor(ed_key))[1] == 1
    assert (
        parse_cose_key_input({"1": 3, "3": COSE_RS256, "-1": b64(b"mod"), "-2": b64(b"exp")})[-1]
        == b"mod"
    )
    assert parse_cose_key_input({"1": 1, "3": COSE_EDDSA, "-1": 6, "-2": b64(b"k" * 32)})[-2] == (
        b"k" * 32
    )
    with pytest.raises(CBORError):
        parse_cose_key_input(b64(cbor([1, 2, 3])))
    with pytest.raises(CBORError):
        parse_cose_key_input(cbor([1, 2, 3]))
    with pytest.raises(DecodeError):
        parse_cose_key_input(12345)

    # Packed & fido-u2f error branches
    assert verify_packed_attestation({"alg": "bad", "sig": b"s"}, b"a", b"c", es256_key).status == (
        "failed"
    )
    assert (
        verify_packed_attestation(
            {"alg": COSE_ES256, "sig": b"s", "x5c": []}, b"a", b"c", es256_key
        ).status
        == "failed"
    )
    assert (
        verify_packed_attestation(
            {"alg": COSE_ES256, "sig": b"s", "x5c": [b"not-der"]}, b"a", b"c", es256_key
        ).status
        == "failed"
    )
    assert verify_packed_attestation({"alg": COSE_ES256, "sig": b"s"}, b"a", b"c", None).status == (
        "failed"
    )
    assert (
        verify_packed_attestation(
            {"alg": COSE_ES256, "sig": b"s"}, b"a", b"c", {1: 99, 3: COSE_ES256}
        ).status
        == "failed"
    )

    future_cert = _make_x509_cert(
        ec.generate_private_key(ec.SECP256R1()), days_before=-10, days_after=20
    )
    assert (
        verify_packed_attestation(
            {"alg": COSE_ES256, "sig": b"s", "x5c": [future_cert]}, b"a", b"c", es256_key
        ).status
        == "failed"
    )
    assert (
        verify_fido_u2f_attestation(
            {"sig": b"s", "x5c": []}, b"\x00" * 32, CREDENTIAL_ID, es256_key, b"c"
        ).status
        == "failed"
    )
    assert (
        verify_fido_u2f_attestation(
            {"sig": b"s", "x5c": [b"not-der"]}, b"\x00" * 32, CREDENTIAL_ID, es256_key, b"c"
        ).status
        == "failed"
    )
    assert (
        verify_fido_u2f_attestation(
            {"sig": b"s", "x5c": [future_cert]}, b"\x00" * 32, CREDENTIAL_ID, es256_key, b"c"
        ).status
        == "failed"
    )
    valid_p256_cert = _make_x509_cert(ec.generate_private_key(ec.SECP256R1()))
    assert (
        verify_fido_u2f_attestation(
            {"sig": b"s", "x5c": [valid_p256_cert]}, b"\x00" * 32, CREDENTIAL_ID, rsa_key, b"c"
        ).status
        == "failed"
    )

    # Disabled & unavailable paths on packed attestation in Auditor
    packed_env, _, _ = _registration_with_attestation(
        "packed", {"alg": COSE_ES256, "sig": b"x" * 64}, es256_key
    )
    disabled_res = Auditor(Policy(verify_crypto=False)).audit(packed_env)
    assert disabled_res.observations["cryptoVerification"]["status"] == "disabled"


def test_graceful_fallback_when_crypto_disabled_or_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, capsys: Any
) -> None:
    env = authentication_envelope()
    cose_dummy = {1: 2, 3: COSE_ES256, -1: 1, -2: b"x" * 32, -3: b"y" * 32}
    env["expected"]["credentialPublicKey"] = b64(cbor(cose_dummy))
    artifact = tmp_path / "assertion.json"
    artifact.write_text(json.dumps(env))

    # Disabled explicitly via --no-verify-crypto (even if cryptography is installed)
    policy_disabled = Policy(
        profile="passkey",
        require_user_verification=True,
        require_discoverable_credentials=True,
        verify_crypto=False,
    )
    res_disabled = Auditor(policy_disabled).audit(env)
    assert res_disabled.findings == []
    assert res_disabled.observations["cryptoVerification"]["status"] == "disabled"

    assert main(["lint", str(artifact), "--profile", "passkey", "--no-verify-crypto"]) == 0
    capsys.readouterr()

    # Simulate cryptography not installed
    monkeypatch.setattr(crypto, "CRYPTO_AVAILABLE", False)

    # Auto mode gracefully skips without failing
    res_unavail = Auditor(Policy.for_profile("passkey")).audit(env)
    assert res_unavail.findings == []
    assert res_unavail.observations["cryptoVerification"]["status"] == "unavailable"
    assert verify_assertion_signature(cose_dummy, b"a", b"c", b"s").status == "unavailable"
    assert verify_packed_attestation({}, b"a", b"c", cose_dummy).status == "unavailable"
    assert (
        verify_fido_u2f_attestation({}, b"\x00" * 32, CREDENTIAL_ID, cose_dummy, b"c").status
        == "unavailable"
    )

    # Explicit --verify-crypto fails cleanly with exit 3 and clear install instructions
    with pytest.raises(CryptoUnavailableError):
        Auditor(Policy(verify_crypto=True)).audit(env)

    exit_code = main(["lint", str(artifact), "--profile", "passkey", "--verify-crypto"])
    err = capsys.readouterr().err
    assert exit_code == 3
    assert "pip install 'webauthn-audit[crypto]'" in err
    assert USER_HANDLE is not None
