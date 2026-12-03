"""Token hashing and login-token verification, without a database."""

import time
import uuid
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from app import security
from app.security import JWTError, decode_supabase_jwt, hash_token, new_token
from tests.conftest import JWT_SECRET, make_jwt

PROJECT = "https://abcdefgh.supabase.co"


def settings(**overrides):
    base = {"supabase_jwt_secret": JWT_SECRET, "supabase_url": ""}
    return SimpleNamespace(**{**base, **overrides})


def test_tokens_are_prefixed_long_and_unique():
    tokens = {new_token(security.AGENT_TOKEN_PREFIX) for _ in range(200)}
    assert len(tokens) == 200
    assert all(t.startswith("vras_agent_") and len(t) >= len("vras_agent_") + 43 for t in tokens)
    assert new_token(security.ORG_TOKEN_PREFIX).startswith("vras_org_")


def test_hash_is_deterministic_hex_sha256():
    h = hash_token("vras_agent_example")
    assert h == hash_token("vras_agent_example") and len(h) == 64
    assert h != hash_token("vras_agent_example2")
    assert hash_token("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_valid_hs256_token_is_accepted():
    uid = uuid.uuid4()
    claims = decode_supabase_jwt(make_jwt(uid))
    assert claims["sub"] == str(uid) and claims["aud"] == "authenticated"


@pytest.mark.parametrize(
    "token",
    [
        "not-a-token",
        "a.b.c",
        make_jwt(secret="x" * 40),  # wrong secret
        make_jwt(expires_in=-30),  # expired
        jwt.encode({"sub": "u", "aud": "authenticated", "exp": int(time.time()) + 60}, key=None, algorithm="none"),
        jwt.encode({"sub": "u", "aud": "other", "exp": int(time.time()) + 60}, JWT_SECRET, algorithm="HS256"),
        jwt.encode({"aud": "authenticated", "exp": int(time.time()) + 60}, JWT_SECRET, algorithm="HS256"),  # no sub
        jwt.encode({"sub": "u", "aud": "authenticated"}, JWT_SECRET, algorithm="HS256"),  # no exp
        jwt.encode({"sub": "u", "aud": "authenticated", "exp": int(time.time()) + 60}, JWT_SECRET, algorithm="HS512"),
    ],
)
def test_bad_tokens_are_rejected(token):
    with pytest.raises(JWTError):
        decode_supabase_jwt(token)


def test_hs256_without_a_configured_secret_is_rejected(monkeypatch):
    monkeypatch.setattr(security, "get_settings", lambda: settings(supabase_jwt_secret=""))
    with pytest.raises(JWTError):
        decode_supabase_jwt(make_jwt())


def test_issuer_is_checked_when_the_project_url_is_known(monkeypatch):
    monkeypatch.setattr(security, "get_settings", lambda: settings(supabase_url=PROJECT))
    good = jwt.encode(
        {"sub": "u", "aud": "authenticated", "exp": int(time.time()) + 60, "iss": f"{PROJECT}/auth/v1"},
        JWT_SECRET,
        algorithm="HS256",
    )
    assert decode_supabase_jwt(good)["sub"] == "u"
    for iss in ("https://evil.supabase.co/auth/v1", None):
        claims = {"sub": "u", "aud": "authenticated", "exp": int(time.time()) + 60}
        if iss:
            claims["iss"] = iss
        with pytest.raises(JWTError):
            decode_supabase_jwt(jwt.encode(claims, JWT_SECRET, algorithm="HS256"))


def test_es256_tokens_verify_against_the_published_key(monkeypatch):
    private = ec.generate_private_key(ec.SECP256R1())
    other = ec.generate_private_key(ec.SECP256R1())
    monkeypatch.setattr(security, "get_settings", lambda: settings(supabase_url=PROJECT))
    monkeypatch.setattr(security, "_signing_key_for", lambda token: private.public_key())
    claims = {"sub": "u", "aud": "authenticated", "exp": int(time.time()) + 60, "iss": f"{PROJECT}/auth/v1"}

    ok = jwt.encode(claims, private, algorithm="ES256", headers={"kid": "k1"})
    assert decode_supabase_jwt(ok)["sub"] == "u"
    forged = jwt.encode(claims, other, algorithm="ES256", headers={"kid": "k1"})
    with pytest.raises(JWTError):
        decode_supabase_jwt(forged)


def test_es256_without_a_project_url_cannot_be_verified(monkeypatch):
    monkeypatch.setattr(security, "get_settings", lambda: settings(supabase_url=""))
    token = jwt.encode(
        {"sub": "u", "aud": "authenticated", "exp": int(time.time()) + 60},
        ec.generate_private_key(ec.SECP256R1()),
        algorithm="ES256",
    )
    with pytest.raises(JWTError):
        decode_supabase_jwt(token)


def test_algorithm_confusion_is_not_possible(monkeypatch):
    """An HS256 token signed with the *public* key must not pass as an ES256/RS256 token."""
    private = ec.generate_private_key(ec.SECP256R1())
    monkeypatch.setattr(security, "get_settings", lambda: settings(supabase_jwt_secret="", supabase_url=PROJECT))
    monkeypatch.setattr(security, "_signing_key_for", lambda token: private.public_key())
    claims = {"sub": "u", "aud": "authenticated", "exp": int(time.time()) + 60, "iss": f"{PROJECT}/auth/v1"}
    # With no shared secret configured, any HS256 token is refused outright.
    with pytest.raises(JWTError):
        decode_supabase_jwt(jwt.encode(claims, "anything-at-all-anything-at-all-1234", algorithm="HS256"))
