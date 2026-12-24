import math

import pytest

from attested_changes import canonical_json, sha256_hex


def test_keys_sorted_without_whitespace():
    assert canonical_json({"b": 1, "a": {"d": [1, 2], "c": None}}) == (
        b'{"a":{"c":null,"d":[1,2]},"b":1}'
    )


def test_key_order_is_code_point_not_utf16():
    # UTF-16 order (RFC 8785) would put U+1F600 (lead unit D83D) before U+FF21.
    out = canonical_json({"\U0001f600": 1, "\uff21": 2}).decode()
    assert out == '{"\uff21":2,"\U0001f600":1}'


def test_non_ascii_is_utf8_not_escaped():
    assert canonical_json("é") == b'"\xc3\xa9"'


def test_scalars():
    assert canonical_json([True, False, None, 10**20]) == (
        b"[true,false,null,100000000000000000000]"
    )


def test_float_handling():
    assert canonical_json([1.5, 1.0, 0.0, -0.0, 1e300]) == b"[1.5,1.0,0.0,0,1e+300]"


@pytest.mark.parametrize("bad", [math.nan, math.inf, -math.inf])
def test_nan_and_infinity_rejected(bad):
    with pytest.raises(ValueError):
        canonical_json({"x": [bad]})


@pytest.mark.parametrize("bad", [(1, 2), {1}, b"x", {1: "a"}, object()])
def test_non_json_types_rejected(bad):
    with pytest.raises(TypeError):
        canonical_json(bad)


def test_lone_surrogate_rejected():
    with pytest.raises(ValueError):
        canonical_json("\ud800")


def test_sha256_hex():
    assert sha256_hex(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
