"""Small cryptography helpers shared by the agent and control plane.

- Ed25519 signatures for signed policy bundles, release manifests and
  per-agent request authentication (private key stays on the agent / signer).
- HMAC-SHA256 helper for enrollment token hashing if needed elsewhere.
All signed documents are canonical JSON (sorted keys, compact separators) so
signatures are deterministic across platforms.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SIGNATURE_FIELD = "signature"


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def generate_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def private_key_to_pem(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_private_key_pem(data: bytes) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("not an Ed25519 private key")
    return key


def public_key_bytes(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def public_key_b64(key: Ed25519PublicKey) -> str:
    return b64e(public_key_bytes(key))


def load_public_key_b64(text: str) -> Ed25519PublicKey:
    try:
        raw = b64d(str(text or "").strip())
    except Exception as exc:  # noqa: BLE001
        raise ValueError("invalid public key encoding") from exc
    if len(raw) != 32:
        raise ValueError("invalid Ed25519 public key length")
    return Ed25519PublicKey.from_public_bytes(raw)


def private_public_b64(private_key: Ed25519PrivateKey) -> str:
    return public_key_b64(private_key.public_key())


def sign_bytes(private_key: Ed25519PrivateKey, data: bytes) -> str:
    return b64e(private_key.sign(data))


def verify_bytes(public_key_b64_str: str, data: bytes, signature_b64: str) -> bool:
    try:
        pub = load_public_key_b64(public_key_b64_str)
        sig = b64d(str(signature_b64 or ""))
        pub.verify(sig, data)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def sign_payload(private_key: Ed25519PrivateKey, payload: dict) -> str:
    """Sign a dict that does not contain the signature field."""
    clean = {k: v for k, v in payload.items() if k != SIGNATURE_FIELD}
    return sign_bytes(private_key, canonical_json(clean))


def verify_payload(public_key_b64_str: str, payload: dict, signature_b64: str) -> bool:
    clean = {k: v for k, v in payload.items() if k != SIGNATURE_FIELD}
    return verify_bytes(public_key_b64_str, canonical_json(clean), signature_b64)


def sha256_file_hex(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hmac_hex(secret: str, message: str) -> str:
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


def request_message(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> str:
    return "\n".join([method.upper(), path, str(timestamp), str(nonce), sha256_hex(body or b"")])


def sign_request(private_key: Ed25519PrivateKey, method: str, path: str,
                 timestamp: str, nonce: str, body: bytes) -> str:
    msg = request_message(method, path, timestamp, nonce, body)
    return sign_bytes(private_key, msg.encode("utf-8"))


def verify_request(public_key_b64_str: str, method: str, path: str,
                   timestamp: str, nonce: str, body: bytes, signature: str) -> bool:
    msg = request_message(method, path, timestamp, nonce, body)
    return verify_bytes(public_key_b64_str, msg.encode("utf-8"), signature)
