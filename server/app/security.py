"""Token creation/hashing and Supabase JWT verification."""

import hashlib
import secrets
from functools import lru_cache

import jwt

from app.config import get_settings

AGENT_TOKEN_PREFIX = "vras_agent_"
ORG_TOKEN_PREFIX = "vras_org_"
API_KEY_PREFIX = "vras_key_"


def new_token(prefix: str) -> str:
    """256 bits of randomness. Shown to the user once, never stored."""
    return prefix + secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """SHA-256 hex digest. Fine for high-entropy random tokens (NOT for passwords)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class JWTError(Exception):
    pass


@lru_cache
def _jwks_client(url: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(url, cache_keys=True, lifespan=3600, timeout=10)


def _signing_key_for(token: str):
    settings = get_settings()
    if not settings.supabase_url:
        raise JWTError("SUPABASE_URL is not configured")
    jwks_url = f"{settings.supabase_url.rstrip('/')}/auth/v1/.well-known/jwks.json"
    return _jwks_client(jwks_url).get_signing_key_from_jwt(token).key


def decode_supabase_jwt(token: str) -> dict:
    """Verify a Supabase access token and return its claims.

    Supabase projects sign tokens either with a shared secret (legacy HS256) or
    with asymmetric signing keys (ES256/RS256) published at the project's JWKS
    URL. We support both and reject everything else, including alg=none.
    """
    settings = get_settings()
    try:
        alg = jwt.get_unverified_header(token).get("alg")
        if alg == "HS256":
            if not settings.supabase_jwt_secret:
                raise JWTError("HS256 token received but SUPABASE_JWT_SECRET is not set")
            key = settings.supabase_jwt_secret
        elif alg in ("ES256", "RS256"):
            key = _signing_key_for(token)
        else:
            raise JWTError(f"Unsupported token algorithm: {alg}")

        claims = jwt.decode(
            token,
            key,
            algorithms=[alg],
            audience="authenticated",
            options={"require": ["exp", "sub"]},
        )
    except jwt.PyJWTError as exc:
        raise JWTError(str(exc)) from exc

    if settings.supabase_url:
        expected_iss = f"{settings.supabase_url.rstrip('/')}/auth/v1"
        if claims.get("iss") != expected_iss:
            raise JWTError("Token issuer does not match this project")
    return claims
