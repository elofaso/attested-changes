"""Deterministic JSON serialization and SHA-256.

Follows RFC 8785 (JCS) only as far as the standard library allows. Two known
divergences, both pinned by tests:

* Object keys are sorted by Unicode code point (Python's string order), not by
  UTF-16 code units. The two differ only between characters above U+FFFF and
  characters in U+E000..U+FFFF.
* Floats are written with ``repr``, so ``1.0`` stays ``1.0`` and large or small
  magnitudes use Python's exponent form. ``-0.0`` is written as ``0``.
"""

import hashlib
import json
import math
from typing import Any


def normalize_json(obj: Any) -> Any:
    """Return a deep copy of ``obj`` holding only exact JSON types.

    Refuses subclasses, tuples, non-string keys and other types (TypeError) and
    NaN or infinity (ValueError), so that nothing is silently coerced.
    """
    kind = type(obj)
    if obj is None or kind in (bool, int, str):
        return obj
    if kind is float:
        if not math.isfinite(obj):
            raise ValueError("NaN and Infinity are not JSON values")
        return 0 if obj == 0.0 and math.copysign(1.0, obj) < 0 else obj
    if kind is list:
        return [normalize_json(item) for item in obj]
    if kind is dict:
        result = {}
        for key, value in obj.items():
            if type(key) is not str:
                raise TypeError(f"object key of type {type(key).__name__} is not a string")
            result[key] = normalize_json(value)
        return result
    raise TypeError(f"value of type {kind.__name__} is not a JSON value")


def canonical_json(obj: Any) -> bytes:
    """Serialize to canonical UTF-8 bytes; refuses anything ``normalize_json`` refuses.

    Strings holding lone surrogates cannot be encoded and raise ValueError.
    """
    text = json.dumps(
        normalize_json(obj),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return text.encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Lowercase hex SHA-256 of ``data``."""
    return hashlib.sha256(data).hexdigest()
