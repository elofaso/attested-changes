"""Read-only adapters the verifier uses to read the target back.

Enforced: a reader calls only the operations in its own table; anything else is
refused without a call. A paginated or truncated AWS reply is an error.

Not enforced: that the identity behind a reader is read-only, or differs from the
identity that made the change. That is the deployment's IAM policy.
"""

import copy
from collections.abc import Callable
from datetime import datetime
from typing import Any, Protocol

from .canonical import canonical_json
from .credentials.aws_sts import Credentials
from .faketarget import FakeTarget


class ReadError(RuntimeError):
    """The target could not be read completely."""


class ReadRefused(ReadError):
    """The call is not one this reader makes; nothing was called."""


class CheckReader(Protocol):
    tools: frozenset[str]

    def read(self, tool: str, args: dict) -> Any:
        """A JSON value, or raise."""
        ...


class FakeReader(CheckReader):
    """The read calls of a ``FakeTarget``."""

    tools = frozenset({"describe_security_group", "list_tags"})

    def __init__(self, target: FakeTarget) -> None:
        self._target = target

    def read(self, tool: str, args: dict) -> Any:
        if tool not in self.tools:
            raise ReadRefused(f"not a read tool: {tool!r}")
        return self._target.call(tool, copy.deepcopy(args))


_AWS_READS = {
    "ec2.describe_security_groups": ("ec2", "describe_security_groups"),
    "ec2.describe_tags": ("ec2", "describe_tags"),
    "s3.get_bucket_tagging": ("s3", "get_bucket_tagging"),
    "s3.get_public_access_block": ("s3", "get_public_access_block"),
}


def _boto_client(service: str, region: str, credentials: Credentials | None) -> Any:
    try:
        import boto3
    except ImportError as exc:
        raise ImportError(
            "AwsReader needs the 'aws' extra: pip install 'attested-changes[aws]'"
        ) from exc
    keys = {}
    if credentials is not None:
        keys = {
            "aws_access_key_id": credentials.access_key_id,
            "aws_secret_access_key": credentials.secret_access_key,
            "aws_session_token": credentials.session_token,
        }
    return boto3.client(service, region_name=region, **keys)


def _json(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if type(value) is dict:
        return {key: _json(item) for key, item in value.items()}
    if type(value) is list:
        return [_json(item) for item in value]
    return value


class AwsReader(CheckReader):
    """Named ``service.operation``. ``credentials`` None means the ambient identity."""

    tools = frozenset(_AWS_READS)

    def __init__(
        self,
        credentials: Credentials | None,
        region: str,
        client_factory: Callable[[str, str, Credentials | None], Any] | None = None,
    ) -> None:
        self._credentials = credentials
        self._region = region
        self._factory = client_factory or _boto_client

    def read(self, tool: str, args: dict) -> Any:
        """Refuses (``ReadRefused``) another tool, or args asking for a later page.

        Refuses (``ReadError``) a failed call, a partial reply and a reply that
        is not JSON after datetimes are written as ISO strings.
        """
        if tool not in self.tools:
            raise ReadRefused(f"not a read tool: {tool!r}")
        if "NextToken" in args:
            # A later page carries no NextToken of its own, so it would look whole.
            raise ReadRefused("args: NextToken would read part of the result")
        service, operation = _AWS_READS[tool]
        client = self._factory(service, self._region, self._credentials)
        try:
            reply = getattr(client, operation)(**copy.deepcopy(args))
        except Exception as exc:  # the error code only, not the full text
            error = getattr(exc, "response", None)
            code = error.get("Error", {}).get("Code", "") if isinstance(error, dict) else ""
            raise ReadError(f"{tool} failed: {type(exc).__name__} {code}".strip()) from exc
        if type(reply) is not dict:
            raise ReadError(f"{tool}: reply is not an object")
        if reply.get("NextToken") is not None or reply.get("IsTruncated"):
            raise ReadError(f"{tool}: the reply is only part of the result")
        found = _json({k: v for k, v in reply.items() if k != "ResponseMetadata"})
        try:
            canonical_json(found)
        except (TypeError, ValueError, RecursionError) as exc:
            raise ReadError(f"{tool}: reply is not JSON: {type(exc).__name__}") from exc
        return found
