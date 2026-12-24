import base64

import pytest

from attested_changes import KeyFormatError, SignatureError, Signer, Verifier, canonical_json


@pytest.fixture
def signer() -> Signer:
    return Signer.generate()


def decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def test_round_trip_and_format(signer):
    token = signer.sign("lease", {"b": 2, "a": [1, "é"]})
    body, _ = token.split(".")
    assert "=" not in token
    assert decode(body) == canonical_json({"kind": "lease", "a": [1, "é"], "b": 2})
    assert Verifier.from_signer(signer).verify(token, "lease") == {"a": [1, "é"], "b": 2}


def test_key_order_does_not_change_the_token(signer):
    assert signer.sign("k", {"a": 1, "b": 2}) == signer.sign("k", {"b": 2, "a": 1})


@pytest.mark.parametrize("part", [0, 1])
def test_tampering_any_byte_fails(signer, part):
    verifier = Verifier.from_signer(signer)
    parts = signer.sign("lease", {"a": "value"}).split(".")
    data = decode(parts[part])
    for index in range(len(data)):
        changed = list(parts)
        changed[part] = encode(data[:index] + bytes([data[index] ^ 1]) + data[index + 1 :])
        with pytest.raises(SignatureError):
            verifier.verify(".".join(changed), "lease")


def test_changing_any_character_fails(signer):
    """Including unused trailing bits, which would otherwise decode to the same bytes."""
    verifier = Verifier.from_signer(signer)
    token = signer.sign("lease", {"a": 1})
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    for index, old in enumerate(token):
        for new in alphabet:
            if new != old:
                with pytest.raises(SignatureError):
                    verifier.verify(token[:index] + new + token[index + 1 :], "lease")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda t: t + "=",
        lambda t: t + ".x",
        lambda t: t.replace(".", ""),
        lambda t: t + "\n",
        lambda t: "." + t.split(".")[1],
        lambda t: t.split(".")[0] + ".",
        lambda t: "!" + t,
    ],
)
def test_bad_shape_fails(signer, mutate):
    with pytest.raises(SignatureError):
        Verifier.from_signer(signer).verify(mutate(signer.sign("k", {})), "k")


def test_non_string_token_fails(signer):
    with pytest.raises(SignatureError):
        Verifier.from_signer(signer).verify(None, "k")


def test_wrong_kind_and_wrong_key_fail(signer):
    token = signer.sign("approval", {"a": 1})
    with pytest.raises(SignatureError, match="kind"):
        Verifier.from_signer(signer).verify(token, "lease")
    with pytest.raises(SignatureError, match="signature"):
        Verifier.from_signer(Signer.generate()).verify(token, "approval")


@pytest.mark.parametrize(
    "data", [b"[1]", b"not json", b'{"kind":"k","a":1,"a":2}', b"\xff\xfe", b"{}"]
)
def test_signed_but_unusable_payload_fails(signer, data):
    token = f"{encode(data)}.{encode(signer._key.sign(data))}"
    with pytest.raises(SignatureError):
        Verifier.from_signer(signer).verify(token, "k")


@pytest.mark.parametrize("payload", [{"kind": "other"}, [1], {"a": float("nan")}])
def test_sign_refuses(signer, payload):
    with pytest.raises(ValueError):
        signer.sign("k", payload)


def test_pem(signer):
    from cryptography.hazmat.primitives import serialization

    private = signer._key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public = signer.public_pem()
    token = Signer.from_pem(private).sign("k", {})
    assert Verifier.from_pem(public).verify(token, "k") == {}
    assert Verifier.from_pem(public).public_pem() == public
    for bad in (b"junk", public):
        with pytest.raises(KeyFormatError, match="pem"):
            Signer.from_pem(bad)
    for bad in (b"junk", private):
        with pytest.raises(KeyFormatError, match="pem"):
            Verifier.from_pem(bad)
