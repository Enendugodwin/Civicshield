"""Policy signing and verification.

Trust boundary
--------------
Agents must never act on an unsigned or unverifiable instruction, so every
policy crosses the boundary inside a signed envelope:

    {schema_version, alg, key_id, payload, signature}

``signature`` is a hex digest over the canonical serialization of
``{alg, key_id, payload}``. Binding the key id and algorithm into the signed
material stops an attacker from relabelling a signature with a different key
or algorithm ("algorithm confusion").

Milestone 1 uses HMAC-SHA256: symmetric, dependency-free, and enough to prove
the trust path in a lab. The production profile is Ed25519 (asymmetric) so an
agent host holds only a public key; ``alg`` is in the envelope so the two can
coexist during rollout. See docs/milestone-1.md for the upgrade notes.
"""

from __future__ import annotations

import hmac
from typing import Dict, Mapping

from .errors import SignatureError, ValidationError
from .jsonutil import canonical_bytes
from .models import load_schema
from .validation import validate

ALG_HMAC_SHA256 = "hmac-sha256"
SUPPORTED_ALGS = (ALG_HMAC_SHA256,)


def _signed_material(alg: str, key_id: str, payload: Mapping) -> bytes:
    # Key order is fixed by canonical_bytes, so the same payload always
    # produces the same bytes regardless of how it was parsed.
    return canonical_bytes({"alg": alg, "key_id": key_id, "payload": payload})


class HmacSigner:
    """HMAC-SHA256 signer/verifier for one key id."""

    alg = ALG_HMAC_SHA256

    def __init__(self, key: bytes, key_id: str) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
            raise ValidationError(
                ["signing key must be at least 16 bytes of key material"]
            )
        if not key_id or len(key_id) > 64:
            raise ValidationError(["key_id must be 1-64 characters"])
        self._key = bytes(key)
        self.key_id = key_id

    def sign(self, payload: Mapping) -> str:
        return hmac.new(
            self._key, _signed_material(self.alg, self.key_id, payload), "sha256"
        ).hexdigest()

    def verify(self, payload: Mapping, signature: str) -> bool:
        if not isinstance(signature, str):
            return False
        return hmac.compare_digest(self.sign(payload), signature)


def build_envelope(payload: Mapping, signer: HmacSigner) -> dict:
    """Wrap a payload dict in a signed envelope."""
    if not isinstance(payload, Mapping):
        raise ValidationError(["payload must be a JSON object"])
    from . import SCHEMA_VERSION

    envelope = {
        "schema_version": SCHEMA_VERSION,
        "alg": signer.alg,
        "key_id": signer.key_id,
        "payload": dict(payload),
        "signature": signer.sign(payload),
    }
    errors = validate(envelope, load_schema("envelope"))
    if errors:  # pragma: no cover - would mean our own signer is broken
        raise ValidationError(errors, where="envelope")
    return envelope


def verify_envelope(envelope: dict, keyring: Mapping[str, bytes]) -> dict:
    """Validate shape and signature; return the trusted payload.

    Raises :class:`SignatureError` when the envelope is malformed, the key is
    unknown, or the signature does not match. Never returns a payload that was
    not cryptographically verified.
    """
    if not isinstance(envelope, dict):
        raise SignatureError("envelope must be a JSON object")

    errors = validate(envelope, load_schema("envelope"))
    if errors:
        raise SignatureError("envelope rejected: {}".format("; ".join(errors)))

    alg = envelope["alg"]
    if alg not in SUPPORTED_ALGS:
        raise SignatureError("unsupported signature algorithm '{}'".format(alg))

    key_id = envelope["key_id"]
    key = keyring.get(key_id)
    if key is None:
        raise SignatureError("unknown signing key '{}'".format(key_id))

    payload = envelope["payload"]
    expected = HmacSigner(key, key_id).sign(payload)
    if not hmac.compare_digest(expected, envelope["signature"]):
        raise SignatureError(
            "signature mismatch for key '{}' (payload was altered or signed with another key)".format(
                key_id
            )
        )
    return dict(payload)


def keyring_from_mapping(raw: Dict[str, str]) -> Dict[str, bytes]:
    """Turn ``{key_id: secret}`` strings (e.g. from an env var) into bytes."""
    keyring: Dict[str, bytes] = {}
    for key_id, secret in raw.items():
        if not isinstance(secret, str) or len(secret) < 16:
            raise ValidationError(
                ["key '{}' must be a string of at least 16 characters".format(key_id)]
            )
        keyring[str(key_id)] = secret.encode("utf-8")
    return keyring
