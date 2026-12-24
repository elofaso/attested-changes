"""Ed25519 signed tokens (decision D).

A token is ``base64url(canonical JSON) + "." + base64url(signature)``, without
padding, and the signature covers the canonical JSON bytes. A token is signed,
not encrypted: anyone holding it can read it.

Enforced: the signature, the expected ``kind``, one accepted spelling per token.
Not handled: expiry, revocation, replay (callers do these) and key storage or
rotation.
"""

import base64
import json
import re
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import canonical_json

_B64_RE = re.compile(r"[A-Za-z0-9_-]+")


class SignatureError(ValueError):
    """A token was refused; the message says which part."""


class KeyFormatError(ValueError):
    """PEM bytes do not hold an unencrypted Ed25519 key of the expected half."""


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode(text: str, field: str) -> bytes:
    """Refuse padding, foreign characters and non-canonical trailing bits."""
    if _B64_RE.fullmatch(text) and len(text) % 4 != 1:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
        if _encode(data) == text:
            return data
    raise SignatureError(f"token {field}: not unpadded base64url")


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key in JSON object")
    return result


def _public_pem(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


class Signer:
    """Holds a private key. There is deliberately no way to export it from here."""

    def __init__(self, key: Ed25519PrivateKey) -> None:
        if not isinstance(key, Ed25519PrivateKey):
            raise KeyFormatError("key: must be an Ed25519 private key")
        self._key = key

    @classmethod
    def generate(cls) -> "Signer":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_pem(cls, pem: bytes) -> "Signer":
        """Refuses (``KeyFormatError``) anything but an unencrypted Ed25519 private key."""
        try:
            key = serialization.load_pem_private_key(pem, password=None)
        except Exception as exc:
            raise KeyFormatError(f"pem: cannot load a private key: {type(exc).__name__}") from None
        return cls(key)

    def sign(self, kind: str, payload: dict) -> str:
        """Refuses an empty kind, a payload that sets ``kind`` itself, and non-JSON values."""
        if type(kind) is not str or not kind:
            raise ValueError("kind: must be a non-empty string")
        if type(payload) is not dict or "kind" in payload:
            raise ValueError("payload: must be an object without a 'kind' key")
        data = canonical_json({"kind": kind, **payload})
        return f"{_encode(data)}.{_encode(self._key.sign(data))}"

    def public_key(self) -> Ed25519PublicKey:
        return self._key.public_key()

    def public_pem(self) -> bytes:
        return _public_pem(self._key.public_key())


class Verifier:
    """Holds a public key."""

    def __init__(self, key: Ed25519PublicKey) -> None:
        if not isinstance(key, Ed25519PublicKey):
            raise KeyFormatError("key: must be an Ed25519 public key")
        self._key = key

    @classmethod
    def from_pem(cls, pem: bytes) -> "Verifier":
        """Refuses (``KeyFormatError``) anything but an Ed25519 public key."""
        try:
            key = serialization.load_pem_public_key(pem)
        except Exception as exc:
            raise KeyFormatError(f"pem: cannot load a public key: {type(exc).__name__}") from None
        return cls(key)

    @classmethod
    def from_signer(cls, signer: Signer) -> "Verifier":
        return cls(signer.public_key())

    def public_pem(self) -> bytes:
        return _public_pem(self._key)

    def verify(self, token: str, kind: str) -> dict:
        """Return the payload without ``kind``, or raise ``SignatureError``.

        Refuses a token that is not two base64url parts, a bad signature, a
        payload that is not a JSON object and a kind other than ``kind``. Nothing
        in the payload is read before the signature has been checked.
        """
        if type(token) is not str or token.count(".") != 1:
            raise SignatureError("token: must be two parts separated by '.'")
        body, signature = token.split(".")
        data = _decode(body, "payload")
        try:
            self._key.verify(_decode(signature, "signature"), data)
        except InvalidSignature:
            raise SignatureError("token signature: does not verify") from None
        try:
            payload = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_keys)
        except (ValueError, RecursionError) as exc:
            raise SignatureError(f"token payload: not valid JSON: {type(exc).__name__}") from exc
        if type(payload) is not dict:
            raise SignatureError("token payload: must be an object")
        if payload.pop("kind", None) != kind:
            raise SignatureError(f"token kind: expected {kind!r}")
        return payload
