"""The pure-Python Ed25519 verifier, against the RFC 8032 vectors and against the `cryptography` library."""
import os

import pytest

from agent.shared import ed25519

# RFC 8032 section 7.1: (public key, message, signature)
VECTORS = [
    ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]  # fmt: skip


@pytest.mark.parametrize("pub,msg,sig", VECTORS)
def test_the_rfc_vectors_verify(pub, msg, sig):
    assert ed25519.verify(bytes.fromhex(pub), bytes.fromhex(msg), bytes.fromhex(sig))


@pytest.mark.parametrize("pub,msg,sig", VECTORS)
def test_any_change_to_key_message_or_signature_fails(pub, msg, sig):
    pub_b, msg_b, sig_b = bytes.fromhex(pub), bytes.fromhex(msg), bytes.fromhex(sig)
    assert not ed25519.verify(pub_b, msg_b + b"x", sig_b)
    for i in (0, 31, 32, 63):
        bad = bytearray(sig_b)
        bad[i] ^= 1
        assert not ed25519.verify(pub_b, msg_b, bytes(bad))
    other = bytearray(pub_b)
    other[5] ^= 1
    assert not ed25519.verify(bytes(other), msg_b, sig_b)


def test_malformed_input_is_a_no_not_a_crash():
    pub, msg, sig = (bytes.fromhex(x) for x in VECTORS[1])
    assert not ed25519.verify(pub[:31], msg, sig)
    assert not ed25519.verify(pub, msg, sig[:63])
    assert not ed25519.verify(b"\xff" * 32, msg, sig)  # not a point on the curve
    assert not ed25519.verify(pub, msg, b"\x00" * 64)
    assert not ed25519.verify(pub, msg, b"")


def test_a_second_encoding_of_the_same_signature_is_refused():
    pub, msg, sig = (bytes.fromhex(x) for x in VECTORS[1])
    q = 2**252 + 27742317777372353535851937790883648493
    s = int.from_bytes(sig[32:], "little") + q  # same maths, larger encoding (still fits in 32 bytes)
    assert not ed25519.verify(pub, msg, sig[:32] + s.to_bytes(32, "little"))


def test_it_agrees_with_the_cryptography_library_on_random_input():
    ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    from cryptography.hazmat.primitives import serialization as ser

    for n in (0, 1, 31, 200, 1500):
        key = ed.Ed25519PrivateKey.generate()
        pub = key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
        msg = os.urandom(n)
        sig = key.sign(msg)
        assert ed25519.verify(pub, msg, sig)
        assert not ed25519.verify(pub, msg + b"!", sig)
        flipped = bytearray(sig)
        flipped[40] ^= 0x10
        assert not ed25519.verify(pub, msg, bytes(flipped))
