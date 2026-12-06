"""Ed25519 signing of approved jobs.

The private key lives only in the server's environment (JOB_SIGNING_KEY, base64 of a 32-byte seed). The agent pins the
matching public key when its owner opts in, and refuses anything that does not verify. We sign the exact text that is
stored in jobs.payload, so there is no re-serialising on either side that could change the bytes.
"""

import base64
import json
import secrets
from datetime import datetime
from uuid import UUID

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.config import get_settings
from app.errors import ApiError


def _private(seed_b64: str) -> Ed25519PrivateKey:
    try:
        seed = base64.b64decode(seed_b64, validate=True)
        if len(seed) != 32:
            raise ValueError("wrong length")
        return Ed25519PrivateKey.from_private_bytes(seed)
    except ValueError as exc:
        raise ApiError(503, "JOBS_NOT_CONFIGURED", "JOB_SIGNING_KEY is not a valid base64 32-byte key") from exc


def configured() -> bool:
    return bool(get_settings().job_signing_key)


def _key() -> Ed25519PrivateKey:
    seed = get_settings().job_signing_key
    if not seed:
        raise ApiError(503, "JOBS_NOT_CONFIGURED", "Update-now jobs are not switched on for this VRAS server")
    return _private(seed)


def public_key_b64() -> str:
    raw = _key().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def generate() -> tuple[str, str]:
    """A new (seed, public key) pair, both base64. Used by `python -m app.cli gen-job-key`."""
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(seed).decode(), base64.b64encode(pub).decode()


def build_payload(
    job_id: UUID, agent_id: UUID, org_id: UUID, kind: str, params: dict, approved_at: datetime, expires_at: datetime
) -> str:
    """The text that gets signed. Sorted keys and no spaces: one job always produces the same bytes."""
    return json.dumps(
        {
            "v": 1, "job_id": str(job_id), "agent_id": str(agent_id), "org_id": str(org_id), "kind": kind,
            "params": params, "approved_at": approved_at.isoformat(), "expires_at": expires_at.isoformat(),
            "nonce": secrets.token_hex(8),
        },
        sort_keys=True,
        separators=(",", ":"),
    )  # fmt: skip


def sign(payload: str) -> str:
    return base64.b64encode(_key().sign(payload.encode())).decode()
