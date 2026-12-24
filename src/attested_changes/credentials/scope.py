"""From a plan's credential scope to what STS is asked for."""

import re

from ..plan import CredentialScope

# STS takes ASCII only; ``\w`` in Python would let other letters through.
_INVALID = re.compile(r"[^A-Za-z0-9_+=,.@-]")
_LEASE_CHARS = 16
_MAX_NAME = 64


def session_policy(scope: CredentialScope) -> dict:
    """One Allow statement for the scope's actions and resources, nothing else.

    As a session policy it can only narrow what the role already allows. It does
    not tie the credentials to the plan's steps, their arguments or their order.
    """
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": list(scope.actions),
                "Resource": list(scope.resources),
            }
        ],
    }


def session_name(lease_id: str, ticket: str) -> str:
    """A valid role session name: ticket, then the first 16 characters of the lease id.

    Invalid characters become ``-``. A long ticket is cut so the lease part stays.
    Refuses an empty lease id or ticket (``ValueError``).
    """
    if not lease_id or not ticket:
        raise ValueError("session name: lease_id and ticket must not be empty")
    tail = lease_id[:_LEASE_CHARS]
    head = ticket[: _MAX_NAME - len(tail) - 1]
    return _INVALID.sub("-", f"{head}-{tail}")
