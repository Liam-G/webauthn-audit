from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any

from .cbor import CBORError, decode_one
from .codec import DecodeError, b64url_decode

try:
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
    from cryptography.x509.oid import NameOID

    CRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised in minimal environment without [crypto]
    CRYPTO_AVAILABLE = False

COSE_ES256 = -7
COSE_EDDSA = -8
COSE_ES384 = -35
COSE_ES512 = -36
COSE_PS256 = -37
COSE_RS256 = -257

SUPPORTED_ALGORITHMS: dict[int, str] = {
    COSE_ES256: "ES256",
    COSE_ES384: "ES384",
    COSE_ES512: "ES512",
    COSE_RS256: "RS256",
    COSE_PS256: "PS256",
    COSE_EDDSA: "EdDSA",
}

FIDO_AAGUID_OID = "1.3.6.1.4.1.45724.1.1.4"
CRYPTO_INSTALL_HINT = "run pip install 'cryptography>=43,<47' to enable cryptographic verification"
PACKED_SUBJECT_OU = "Authenticator Attestation"
COSE_LABEL_PATTERN = re.compile(r"0|-?[1-9][0-9]{0,9}")


class CryptoError(ValueError):
    """Base error for WebAuthn cryptographic verification."""


class CryptoUnavailableError(CryptoError):
    """Raised when cryptographic verification is explicitly requested without cryptography."""


@dataclass(frozen=True)
class VerificationResult:
    status: str  # "verified", "failed", "unsupported", "unavailable"
    detail: str
    algorithm: int | None = None
    mode: str | None = None
    # Points for human review that do not change a "verified" status.
    notes: tuple[str, ...] = ()


def is_crypto_available() -> bool:
    """Return True when the optional ``cryptography`` package is importable."""
    return CRYPTO_AVAILABLE


def require_crypto() -> None:
    """Raise CryptoUnavailableError if the optional ``cryptography`` package is absent."""
    if not is_crypto_available():
        raise CryptoUnavailableError(
            "cryptographic verification requires the optional 'cryptography' package; "
            "install it with: pip install 'cryptography>=43,<47'"
        )


def parse_cose_key_input(value: Any) -> dict[Any, Any]:
    """Normalize a COSE public key supplied as base64url CBOR, raw CBOR bytes, or a JSON map."""
    if isinstance(value, str):
        raw = b64url_decode(value, field="credentialPublicKey")
        decoded, _ = decode_one(raw)
        if not isinstance(decoded, dict):
            raise CBORError("credentialPublicKey CBOR value must be a COSE_Key map")
        return decoded
    if isinstance(value, bytes):
        decoded, _ = decode_one(value)
        if not isinstance(decoded, dict):
            raise CBORError("credentialPublicKey CBOR value must be a COSE_Key map")
        return decoded
    if isinstance(value, dict):
        normalized: dict[Any, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and COSE_LABEL_PATTERN.fullmatch(key):
                normalized[int(key)] = item
            else:
                normalized[key] = item
        kty = normalized.get(1)
        byte_labels: tuple[int, ...] = ()
        if kty == 2:
            byte_labels = (-2, -3)
        elif kty == 3:
            byte_labels = (-1, -2)
        elif kty == 1:
            byte_labels = (-2,)
        for label in byte_labels:
            item = normalized.get(label)
            if isinstance(item, str):
                normalized[label] = b64url_decode(item, field=f"credentialPublicKey[{label}]")
        return normalized
    raise DecodeError("credentialPublicKey must be a base64url CBOR string or COSE_Key object")


def _ec_curve_for_cose(crv: int) -> tuple[Any, int] | None:
    if crv == 1:
        return ec.SECP256R1(), 32
    if crv == 2:
        return ec.SECP384R1(), 48
    if crv == 3:
        return ec.SECP521R1(), 66
    return None


def _ec_params_for_alg(alg: int) -> tuple[int, type[Any], Any] | None:
    if alg == COSE_ES256:
        return 1, ec.SECP256R1, hashes.SHA256()
    if alg == COSE_ES384:
        return 2, ec.SECP384R1, hashes.SHA384()
    if alg == COSE_ES512:
        return 3, ec.SECP521R1, hashes.SHA512()
    return None


def cose_key_to_public_key(cose_key: dict[Any, Any]) -> Any:
    """Convert a COSE_Key dictionary into a ``cryptography`` public key object."""
    require_crypto()
    if not isinstance(cose_key, dict):
        raise CryptoError("COSE key must be a map")
    kty = cose_key.get(1)
    if not isinstance(kty, int):
        raise CryptoError("COSE key lacks integer kty (1)")

    if kty == 2:  # EC2
        crv = cose_key.get(-1)
        x = cose_key.get(-2)
        y = cose_key.get(-3)
        if not isinstance(crv, int):
            raise CryptoError("EC2 COSE key lacks integer curve (-1)")
        curve_info = _ec_curve_for_cose(crv)
        if curve_info is None:
            raise CryptoError(f"unsupported EC2 curve {crv}")
        curve, coord_len = curve_info
        if not isinstance(x, bytes) or not isinstance(y, bytes):
            raise CryptoError("EC2 COSE key lacks byte coordinates (-2, -3)")
        if len(x) != coord_len or len(y) != coord_len:
            raise CryptoError(f"EC2 COSE key coordinates must be {coord_len} bytes for curve {crv}")
        try:
            numbers = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"),
                int.from_bytes(y, "big"),
                curve,
            )
            return numbers.public_key()
        except ValueError as exc:
            raise CryptoError(f"invalid EC2 public key point: {exc}") from exc

    if kty == 3:  # RSA
        modulus = cose_key.get(-1)
        exponent = cose_key.get(-2)
        if (
            not isinstance(modulus, bytes)
            or not isinstance(exponent, bytes)
            or not modulus
            or not exponent
        ):
            raise CryptoError("RSA COSE key lacks non-empty modulus (-1) or exponent (-2)")
        try:
            rsa_numbers = rsa.RSAPublicNumbers(
                int.from_bytes(exponent, "big"),
                int.from_bytes(modulus, "big"),
            )
            return rsa_numbers.public_key()
        except ValueError as exc:
            raise CryptoError(f"invalid RSA public key: {exc}") from exc

    if kty == 1:  # OKP
        crv = cose_key.get(-1)
        x = cose_key.get(-2)
        if crv != 6:
            raise CryptoError(f"unsupported OKP curve {crv}; only Ed25519 (6) is supported")
        if not isinstance(x, bytes) or len(x) != 32:
            raise CryptoError("Ed25519 COSE key must have a 32-byte public key (-2)")
        try:
            return ed25519.Ed25519PublicKey.from_public_bytes(x)
        except ValueError as exc:
            raise CryptoError(f"invalid Ed25519 public key: {exc}") from exc

    raise CryptoError(f"unsupported COSE key type {kty}")


def _fail_closed(
    check: Callable[[], VerificationResult], algorithm: int | None, mode: str
) -> VerificationResult:
    """Turn every error raised by hostile keys and certificates into a failed verification."""
    try:
        return check()
    except CryptoError as exc:
        detail = str(exc)
    except Exception as exc:
        # cryptography raises InvalidVersion, DuplicateExtension, UnsupportedAlgorithm, KeyError
        # and others for malformed certificates, often only when an attribute is first read.
        detail = f"malformed or unsupported cryptographic material ({type(exc).__name__})"
    return VerificationResult("failed", detail, algorithm, mode)


def _verify_signature_with_key(
    public_key: Any,
    alg: int,
    signature: bytes,
    data: bytes,
    *,
    mode: str,
) -> VerificationResult:
    if alg not in SUPPORTED_ALGORITHMS:
        return VerificationResult(
            status="unsupported",
            detail=f"COSE algorithm {alg} is not supported for cryptographic verification",
            algorithm=alg,
            mode=mode,
        )

    try:
        ec_params = _ec_params_for_alg(alg)
        if ec_params is not None:
            _, expected_curve_cls, hash_alg = ec_params
            if not isinstance(public_key, ec.EllipticCurvePublicKey):
                return VerificationResult(
                    status="failed",
                    detail=f"COSE algorithm {SUPPORTED_ALGORITHMS[alg]} requires an EC public key",
                    algorithm=alg,
                    mode=mode,
                )
            if not isinstance(public_key.curve, expected_curve_cls):
                return VerificationResult(
                    status="failed",
                    detail=(
                        f"EC public key curve does not match "
                        f"COSE algorithm {SUPPORTED_ALGORITHMS[alg]}"
                    ),
                    algorithm=alg,
                    mode=mode,
                )
            public_key.verify(signature, data, ec.ECDSA(hash_alg))
        elif alg == COSE_RS256:
            if not isinstance(public_key, rsa.RSAPublicKey):
                return VerificationResult(
                    status="failed",
                    detail="COSE algorithm RS256 requires an RSA public key",
                    algorithm=alg,
                    mode=mode,
                )
            public_key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        elif alg == COSE_PS256:
            if not isinstance(public_key, rsa.RSAPublicKey):
                return VerificationResult(
                    status="failed",
                    detail="COSE algorithm PS256 requires an RSA public key",
                    algorithm=alg,
                    mode=mode,
                )
            public_key.verify(
                signature,
                data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.DIGEST_LENGTH,  # RFC 8230 §2
                ),
                hashes.SHA256(),
            )
        elif alg == COSE_EDDSA:
            if not isinstance(public_key, ed25519.Ed25519PublicKey):
                return VerificationResult(
                    status="failed",
                    detail="COSE algorithm EdDSA requires an Ed25519 public key",
                    algorithm=alg,
                    mode=mode,
                )
            public_key.verify(signature, data)
    except InvalidSignature:
        return VerificationResult(
            status="failed",
            detail=f"{SUPPORTED_ALGORITHMS[alg]} signature verification failed",
            algorithm=alg,
            mode=mode,
        )
    except (ValueError, TypeError) as exc:
        return VerificationResult(
            status="failed",
            detail=f"cryptographic verification error: {exc}",
            algorithm=alg,
            mode=mode,
        )

    return VerificationResult(
        status="verified",
        detail=f"{SUPPORTED_ALGORITHMS[alg]} signature verified",
        algorithm=alg,
        mode=mode,
    )


def verify_assertion_signature(
    cose_key: dict[Any, Any],
    auth_data_raw: bytes,
    client_data_raw: bytes,
    signature: bytes,
) -> VerificationResult:
    """Verify a WebAuthn assertion signature over authenticatorData || SHA-256(clientDataJSON)."""
    if not is_crypto_available():
        return VerificationResult(
            status="unavailable",
            detail="optional 'cryptography' package is not installed",
            mode="assertion",
        )
    alg = cose_key.get(3)
    if not isinstance(alg, int):
        return VerificationResult(
            status="failed",
            detail="credentialPublicKey lacks integer COSE algorithm (3)",
            mode="assertion",
        )
    if alg not in SUPPORTED_ALGORITHMS:
        return VerificationResult(
            status="unsupported",
            detail=f"COSE algorithm {alg} is not supported for cryptographic verification",
            algorithm=alg,
            mode="assertion",
        )
    signed_data = auth_data_raw + hashlib.sha256(client_data_raw).digest()
    return _fail_closed(
        lambda: _verify_signature_with_key(
            cose_key_to_public_key(cose_key), alg, signature, signed_data, mode="assertion"
        ),
        alg,
        "assertion",
    )


def _load_certificates(x5c: Any) -> list[Any]:
    if (
        not isinstance(x5c, list)
        or not x5c
        or not all(isinstance(item, bytes) and item for item in x5c)
    ):
        raise CryptoError("x5c must be a non-empty list of DER certificates")
    certificates = []
    for index, der in enumerate(x5c):
        try:
            certificates.append(x509.load_der_x509_certificate(der))
        except ValueError as exc:
            raise CryptoError(f"x5c[{index}] is not a valid X.509 certificate: {exc}") from exc
    return certificates


def _validity_notes(certificates: list[Any], now: datetime | None) -> list[str]:
    """Describe certificates outside their validity period.

    WebAuthn does not make this a failure, and old captures are audited long after the ceremony.
    """
    now = now or datetime.now(timezone.utc)
    notes = []
    for index, certificate in enumerate(certificates):
        if certificate.not_valid_before_utc > now:
            notes.append(f"x5c[{index}]: attestation certificate is not yet valid")
        elif certificate.not_valid_after_utc < now:
            notes.append(f"x5c[{index}]: attestation certificate is expired")
    return notes


def _is_ca(certificate: Any) -> bool | None:
    """Return the BasicConstraints CA flag, or None when the extension is absent."""
    try:
        extension = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
    except x509.ExtensionNotFound:
        return None
    return bool(extension.value.ca)


def _check_packed_certificates(certificates: list[Any], aaguid: bytes | None) -> None:
    """Enforce WebAuthn Level 3 §8.2.1 and the x5c chain."""
    leaf = certificates[0]
    if leaf.version != x509.Version.v3:
        raise CryptoError("packed attestation certificate must be X.509 v3")
    for label, oid in (
        ("C", NameOID.COUNTRY_NAME),
        ("O", NameOID.ORGANIZATION_NAME),
        ("OU", NameOID.ORGANIZATIONAL_UNIT_NAME),
        ("CN", NameOID.COMMON_NAME),
    ):
        if not any(attribute.value for attribute in leaf.subject.get_attributes_for_oid(oid)):
            raise CryptoError(f"packed attestation certificate subject lacks {label}")
    units = leaf.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
    if not any(attribute.value == PACKED_SUBJECT_OU for attribute in units):
        raise CryptoError(
            f"packed attestation certificate subject OU must be {PACKED_SUBJECT_OU!r}"
        )
    leaf_is_ca = _is_ca(leaf)
    if leaf_is_ca is None:
        raise CryptoError("packed attestation leaf certificate lacks BasicConstraints extension")
    if leaf_is_ca:
        raise CryptoError("packed attestation leaf cert must have BasicConstraints CA=false")
    try:
        extension = leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier(FIDO_AAGUID_OID))
    except x509.ExtensionNotFound:
        pass
    else:
        if extension.critical:
            raise CryptoError("packed attestation cert AAGUID extension must not be critical")
        if aaguid is not None and extension.value.value != b"\x04\x10" + aaguid:
            raise CryptoError("packed attestation cert AAGUID extension mismatches authData")
    for index, (certificate, issuer) in enumerate(
        zip(certificates, certificates[1:], strict=False)
    ):
        if not _is_ca(issuer):
            raise CryptoError(f"x5c[{index + 1}] issues a certificate but is not a CA")
        try:
            certificate.verify_directly_issued_by(issuer)
        except (ValueError, TypeError, InvalidSignature) as exc:
            raise CryptoError(
                f"packed attestation certificate chain error at x5c[{index}]: "
                f"{exc or type(exc).__name__}"
            ) from exc


def _verify_packed_x5c(
    x5c: Any,
    alg: int,
    sig: bytes,
    verification_data: bytes,
    *,
    aaguid: bytes | None,
    now: datetime | None,
) -> VerificationResult:
    certificates = _load_certificates(x5c)
    outcome = _verify_signature_with_key(
        certificates[0].public_key(), alg, sig, verification_data, mode="packed-x5c"
    )
    if outcome.status != "verified":
        return outcome
    _check_packed_certificates(certificates, aaguid)
    return replace(outcome, notes=tuple(_validity_notes(certificates, now)))


def verify_packed_attestation(
    att_stmt: dict[Any, Any],
    auth_data_raw: bytes,
    client_data_raw: bytes,
    credential_public_key: dict[Any, Any] | None,
    *,
    aaguid: bytes | None = None,
    now: datetime | None = None,
) -> VerificationResult:
    """Verify a WebAuthn ``packed`` attestation statement (self or ``x5c``)."""
    if not is_crypto_available():
        return VerificationResult(
            status="unavailable",
            detail="optional 'cryptography' package is not installed",
            mode="packed",
        )
    alg = att_stmt.get("alg")
    sig = att_stmt.get("sig")
    if not isinstance(alg, int) or not isinstance(sig, bytes):
        return VerificationResult(
            status="failed",
            detail="packed attestation statement requires integer 'alg' and byte string 'sig'",
            algorithm=alg if isinstance(alg, int) else None,
            mode="packed",
        )
    verification_data = auth_data_raw + hashlib.sha256(client_data_raw).digest()

    if "x5c" in att_stmt:
        return _fail_closed(
            lambda: _verify_packed_x5c(
                att_stmt["x5c"], alg, sig, verification_data, aaguid=aaguid, now=now
            ),
            alg,
            "packed-x5c",
        )

    # Self attestation
    if not isinstance(credential_public_key, dict):
        return VerificationResult(
            status="failed",
            detail="packed self-attestation requires a valid credentialPublicKey",
            algorithm=alg,
            mode="packed-self",
        )
    cred_alg = credential_public_key.get(3)
    if cred_alg != alg:
        return VerificationResult(
            status="failed",
            detail=(
                f"packed self-attestation alg ({alg}) does not match "
                f"credentialPublicKey alg ({cred_alg})"
            ),
            algorithm=alg,
            mode="packed-self",
        )
    return _fail_closed(
        lambda: _verify_signature_with_key(
            cose_key_to_public_key(credential_public_key),
            alg,
            sig,
            verification_data,
            mode="packed-self",
        ),
        alg,
        "packed-self",
    )


def verify_fido_u2f_attestation(
    att_stmt: dict[Any, Any],
    rp_id_hash: bytes,
    credential_id: bytes | None,
    credential_public_key: dict[Any, Any] | None,
    client_data_raw: bytes,
    *,
    now: datetime | None = None,
) -> VerificationResult:
    """Verify a WebAuthn ``fido-u2f`` attestation statement."""
    if not is_crypto_available():
        return VerificationResult(
            status="unavailable",
            detail="optional 'cryptography' package is not installed",
            mode="fido-u2f",
        )
    return _fail_closed(
        lambda: _verify_fido_u2f(
            att_stmt, rp_id_hash, credential_id, credential_public_key, client_data_raw, now
        ),
        COSE_ES256,
        "fido-u2f",
    )


def _verify_fido_u2f(
    att_stmt: dict[Any, Any],
    rp_id_hash: bytes,
    credential_id: bytes | None,
    credential_public_key: dict[Any, Any] | None,
    client_data_raw: bytes,
    now: datetime | None,
) -> VerificationResult:
    sig = att_stmt.get("sig")
    x5c = att_stmt.get("x5c")
    if not isinstance(sig, bytes) or not isinstance(x5c, list) or len(x5c) != 1:
        raise CryptoError("fido-u2f attestation requires byte string 'sig' and single-cert 'x5c'")
    certificates = _load_certificates(x5c)
    att_pub = certificates[0].public_key()
    if not isinstance(att_pub, ec.EllipticCurvePublicKey) or not isinstance(
        att_pub.curve, ec.SECP256R1
    ):
        raise CryptoError("fido-u2f attestation certificate public key must be EC P-256")
    if (
        not isinstance(credential_public_key, dict)
        or credential_public_key.get(1) != 2
        or credential_public_key.get(-1) != 1
        or not isinstance(credential_public_key.get(-2), bytes)
        or not isinstance(credential_public_key.get(-3), bytes)
        or len(credential_public_key[-2]) != 32
        or len(credential_public_key[-3]) != 32
        or not credential_id
    ):
        raise CryptoError("fido-u2f requires an EC P-256 credentialPublicKey and credentialId")
    public_key_u2f = b"\x04" + credential_public_key[-2] + credential_public_key[-3]
    client_data_hash = hashlib.sha256(client_data_raw).digest()
    verification_data = b"\x00" + rp_id_hash + client_data_hash + credential_id + public_key_u2f
    outcome = _verify_signature_with_key(
        att_pub, COSE_ES256, sig, verification_data, mode="fido-u2f"
    )
    if outcome.status != "verified":
        return outcome
    return replace(outcome, notes=tuple(_validity_notes(certificates, now)))
