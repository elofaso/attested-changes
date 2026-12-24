"""Minting AWS session credentials, fake (tests) or real (``aws`` extra).

The secret key and session token are kept out of ``repr``, ``str`` and error
messages. They are still plain attributes: code that reads, copies or serializes
a ``Credentials`` can expose them. STS credentials cannot be recalled; they last
until ``expiration``.
"""

import json
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

MIN_DURATION = 900
MAX_DURATION = 3600
_MAX_POLICY_CHARS = 2048


class MintError(RuntimeError):
    """Credentials could not be minted."""


@dataclass(frozen=True, repr=False)
class Credentials:
    """One role session's credentials."""

    access_key_id: str
    secret_access_key: str
    session_token: str
    expiration: datetime

    def __post_init__(self) -> None:
        """Refuse empty text and a naive or non-UTC expiration, naming only the field."""
        for name in ("access_key_id", "secret_access_key", "session_token"):
            value = getattr(self, name)
            if type(value) is not str or not value:
                raise ValueError(f"{name}: must be a non-empty string")
        at = self.expiration
        if not isinstance(at, datetime) or at.utcoffset() != timedelta(0):
            raise ValueError("expiration: must be a timezone-aware UTC datetime")

    def __repr__(self) -> str:
        return (
            f"Credentials(access_key_id={self.access_key_id!r}, "
            f"expiration={self.expiration.isoformat()})"
        )

    __str__ = __repr__


class StsMinter(Protocol):
    """Assumes a role, narrowed by ``policy``, for ``duration_seconds``."""

    def assume(
        self, role_arn: str, session_name: str, policy: dict, duration_seconds: int
    ) -> Credentials: ...


class FakeSts(StsMinter):
    """An in-memory stand-in. Its credentials open nothing."""

    def __init__(self, clock: Callable[[], datetime]) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self.calls: list[tuple[str, str, dict, int]] = []

    def assume(
        self, role_arn: str, session_name: str, policy: dict, duration_seconds: int
    ) -> Credentials:
        """Refuses (``MintError``) a duration outside 900..3600 or a long policy."""
        with self._lock:
            self.calls.append((role_arn, session_name, policy, duration_seconds))
            number = len(self.calls)
        if not MIN_DURATION <= duration_seconds <= MAX_DURATION:
            raise MintError(f"duration_seconds: must be {MIN_DURATION}..{MAX_DURATION}")
        # STS limits the packed size of a policy, which is computed differently.
        # A plain length check only keeps the fake honest about there being a limit.
        if len(json.dumps(policy)) > _MAX_POLICY_CHARS:
            raise MintError(f"policy: longer than {_MAX_POLICY_CHARS} characters")
        return Credentials(
            f"ASIAFAKE{number:012d}",
            f"fake-secret-{number}",
            f"fake-token-{number}",
            self._clock() + timedelta(seconds=duration_seconds),
        )


class BotoSts(StsMinter):
    """``sts:AssumeRole`` through boto3, with the ambient AWS identity."""

    def __init__(self) -> None:
        """Refuses (``ImportError``) to build without the ``aws`` extra."""
        try:
            import boto3
        except ImportError as exc:
            raise ImportError(
                "BotoSts needs the 'aws' extra: pip install 'attested-changes[aws]'"
            ) from exc
        self._client: Any = boto3.client("sts")

    def assume(
        self, role_arn: str, session_name: str, policy: dict, duration_seconds: int
    ) -> Credentials:
        """Refuses (``MintError``) a failed call or a reply without credentials.

        The message carries the AWS error code, not the full error text.
        """
        try:
            response = self._client.assume_role(
                RoleArn=role_arn,
                RoleSessionName=session_name,
                Policy=json.dumps(policy),
                DurationSeconds=duration_seconds,
            )
        except Exception as exc:
            error = getattr(exc, "response", None)
            code = error.get("Error", {}).get("Code", "") if isinstance(error, dict) else ""
            raise MintError(f"AssumeRole failed: {type(exc).__name__} {code}".strip()) from exc
        try:
            found = response["Credentials"]
            return Credentials(
                found["AccessKeyId"],
                found["SecretAccessKey"],
                found["SessionToken"],
                found["Expiration"].astimezone(UTC),
            )
        except Exception as exc:  # no chaining: the reply holds the secrets
            raise MintError(f"AssumeRole reply not understood: {type(exc).__name__}") from None
