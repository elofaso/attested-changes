import re
import sys
import traceback
from datetime import datetime

import pytest

from attested_changes import BotoSts, CredentialScope, Credentials, FakeSts, MintError
from attested_changes.credentials import session_name, session_policy
from conftest import ROLE, T0, FakeClock, scope_dict

SECRET, TOKEN = "s3cr3t-value", "t0ken-value"


def test_policy_document():
    scope = CredentialScope.from_dict(scope_dict())
    assert session_policy(scope) == {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": list(scope.actions), "Resource": list(scope.resources)}
        ],
    }


@pytest.mark.parametrize(
    "lease_id, ticket",
    [
        ("0123456789abcdef0123", "CHG-0001"),
        ("a", "b"),
        ("id with spaces/slash", "CHG 0001:é*"),
        ("0123456789abcdef", "X" * 200),
    ],
)
def test_session_name_is_valid(lease_id, ticket):
    name = session_name(lease_id, ticket)
    assert re.fullmatch(r"[A-Za-z0-9_+=,.@-]{2,64}", name)
    assert name.endswith(re.sub(r"[^A-Za-z0-9]", "-", lease_id[:16]))


def test_session_name_value():
    assert session_name("0123456789abcdef9999", "CHG-0001") == "CHG-0001-0123456789abcdef"
    with pytest.raises(ValueError):
        session_name("", "CHG-0001")


def test_credentials_hide_secrets():
    found = Credentials("ASIAFAKE1", SECRET, TOKEN, T0)
    for text in (repr(found), str(found), f"{found}", repr({"k": [found]})):
        assert "ASIAFAKE1" in text and T0.isoformat() in text
        assert SECRET not in text and TOKEN not in text


@pytest.mark.parametrize(
    "args",
    [
        ("", SECRET, TOKEN, T0),
        ("id", SECRET, TOKEN, datetime(2026, 1, 1)),
        ("id", SECRET.encode(), TOKEN, T0),
    ],
)
def test_credentials_errors_hide_secrets(args):
    with pytest.raises(ValueError) as raised:
        Credentials(*args)
    assert SECRET not in str(raised.value) and TOKEN not in str(raised.value)


def test_fake_sts():
    sts = FakeSts(FakeClock())
    first = sts.assume(ROLE, "name", {"a": 1}, 900)
    second = sts.assume(ROLE, "name", {}, 3600)
    assert first.access_key_id.startswith("ASIAFAKE")
    assert (first.secret_access_key, first.session_token) == ("fake-secret-1", "fake-token-1")
    assert second.secret_access_key == "fake-secret-2"
    assert (first.expiration - T0).total_seconds() == 900
    assert sts.calls == [(ROLE, "name", {"a": 1}, 900), (ROLE, "name", {}, 3600)]


@pytest.mark.parametrize("duration", [899, 3601])
def test_fake_sts_duration_limits(duration):
    with pytest.raises(MintError, match="duration_seconds"):
        FakeSts(FakeClock()).assume(ROLE, "name", {}, duration)


def test_fake_sts_policy_limit():
    with pytest.raises(MintError, match="policy"):
        FakeSts(FakeClock()).assume(ROLE, "name", {"a": "x" * 2048}, 900)


def test_boto_sts_without_boto3_names_the_extra(monkeypatch):
    monkeypatch.setitem(sys.modules, "boto3", None)
    with pytest.raises(ImportError, match="'aws' extra"):
        BotoSts()


def test_boto_sts_bad_reply_hides_secrets(monkeypatch):
    class Client:
        def assume_role(self, **kwargs):
            return {"Credentials": {"SecretAccessKey": SECRET, "SessionToken": TOKEN}}

    class Boto:
        client = staticmethod(lambda name: Client())

    monkeypatch.setitem(sys.modules, "boto3", Boto)
    with pytest.raises(MintError) as raised:
        BotoSts().assume(ROLE, "name", {}, 900)
    text = "".join(traceback.format_exception(raised.value))
    assert SECRET not in text and TOKEN not in text
