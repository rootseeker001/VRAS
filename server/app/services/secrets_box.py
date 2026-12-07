"""Encrypt the few secrets we must be able to use again (a GitHub or Jira token) before they go into the database.

AES-256-GCM with a key from the SECRETS_KEY setting (base64 of 32 random bytes; make one with `python -m app.cli gen-secrets-key`).
The row id and organization are bound to the ciphertext, so a value copied from one row to another does not decrypt. Without
the key the "create the ticket for me" options are switched off (503); the other ticket options still work.
"""

import base64
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import get_settings
from app.errors import ApiError

NOT_CONFIGURED = "TICKET_SECRETS_NOT_CONFIGURED"


def generate() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()


def configured() -> bool:
    return bool(get_settings().secrets_key)


def _box() -> AESGCM:
    raw = get_settings().secrets_key
    if not raw:
        raise ApiError(503, NOT_CONFIGURED, "Creating tickets with a token is not switched on for this VRAS server")
    try:
        key = base64.b64decode(raw, validate=True)
        if len(key) != 32:
            raise ValueError("wrong length")
        return AESGCM(key)
    except ValueError as exc:
        raise ApiError(503, NOT_CONFIGURED, "SECRETS_KEY is not a valid base64 32-byte key") from exc


def seal(plain: str, context: str) -> str:
    nonce = os.urandom(12)
    return base64.b64encode(nonce + _box().encrypt(nonce, plain.encode(), context.encode())).decode()


def unseal(sealed: str, context: str) -> str:
    """The original text, or ApiError 500 when the key changed or the value was altered."""
    try:
        raw = base64.b64decode(sealed, validate=True)
        return _box().decrypt(raw[:12], raw[12:], context.encode()).decode()
    except (InvalidTag, ValueError):
        raise ApiError(
            500, "TICKET_SECRET_UNREADABLE", "The saved token cannot be read (SECRETS_KEY changed?). Delete and add the destination again."
        ) from None
