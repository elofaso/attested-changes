"""Scoped credentials for a lease (decision I2).

``scope`` turns a plan's ``CredentialScope`` into a session policy; ``aws_sts``
mints credentials through the ``StsMinter`` protocol, fake or real.
"""

from ..plan import CredentialScope
from .aws_sts import BotoSts, Credentials, FakeSts, MintError, StsMinter
from .scope import session_name, session_policy

__all__ = [
    "BotoSts",
    "CredentialScope",
    "Credentials",
    "FakeSts",
    "MintError",
    "StsMinter",
    "session_name",
    "session_policy",
]
