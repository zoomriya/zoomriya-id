"""ZOOMRIYA ID's own key for what it keeps secret in its database: the family
email account's password, and the second step's codes (as keyed hashes). It
sits beside the signing key, so a copy of the database alone gives neither
away."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app import keyfiles
from app.config import settings


def _key_path() -> Path:
    return settings.signing_key_path.parent / "second-step.key"


def key() -> bytes:
    """The key, made on first use (this user only)."""
    path = _key_path()
    data = keyfiles.read_or_create(path, lambda: AESGCM.generate_key(bit_length=256))
    if len(data) != 32:
        raise ValueError(f"{path} isn't a 256-bit key")
    return data


def seal(text: str, label: str) -> str:
    """Encrypted (AES-GCM), bound to ``label`` so it can't be moved elsewhere."""
    nonce = secrets.token_bytes(12)
    sealed = AESGCM(key()).encrypt(nonce, text.encode(), label.encode())
    return base64.b64encode(nonce + sealed).decode()


def unseal(sealed: str, label: str) -> str:
    raw = base64.b64decode(sealed)
    return AESGCM(key()).decrypt(raw[:12], raw[12:], label.encode()).decode()


def keyed_hash(text: str) -> str:
    return hmac.new(key(), text.encode(), hashlib.sha256).hexdigest()
