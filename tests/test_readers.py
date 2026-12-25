from datetime import UTC, datetime

import pytest

from attested_changes import AwsReader, Credentials, FakeReader, ReadError, ReadRefused
from attested_changes.faketarget import FakeTarget

GROUP = "sg-0000demo"


@pytest.mark.parametrize("tool", ["authorize_ingress", "tag_resource", "call", "__class__"])
def test_fake_reader_refuses_without_a_call(tool):
    target = FakeTarget({GROUP: {"rules": []}})
    called = []
    target.call = lambda *args: called.append(args)
    with pytest.raises(ReadRefused):
        FakeReader(target).read(tool, {"group_id": GROUP, "port": 22, "cidr": "192.0.2.0/24"})
    assert called == []


def test_fake_reader_reads():
    reader = FakeReader(FakeTarget({GROUP: {"rules": []}}))
    assert reader.read("describe_security_group", {"group_id": GROUP}) == {"rules": []}
    assert reader.read("list_tags", {"resource_id": GROUP}) == {}


class Client:
    def __init__(self, reply):
        self.reply, self.calls = reply, []

    def __getattr__(self, name):
        def operation(**kwargs):
            self.calls.append((name, kwargs))
            if isinstance(self.reply, Exception):
                raise self.reply
            return self.reply

        return operation


def aws(reply, credentials=None):
    client, built = Client(reply), []

    def factory(*args):
        built.append(args)
        return client

    return AwsReader(credentials, "us-east-1", factory), client, built


def test_aws_read():
    when = datetime(2026, 1, 1, tzinfo=UTC)
    credentials = Credentials("ASIAFAKE000000000000", "fake-secret", "fake-token", when)
    reply = {"SecurityGroups": [{"at": when}], "ResponseMetadata": {"RequestId": "r"}}
    reader, client, built = aws(reply, credentials)
    args = {"GroupIds": [GROUP]}
    assert reader.read("ec2.describe_security_groups", args) == {
        "SecurityGroups": [{"at": "2026-01-01T00:00:00+00:00"}]
    }
    assert built == [("ec2", "us-east-1", credentials)]
    assert client.calls == [("describe_security_groups", args)]


@pytest.mark.parametrize(
    "tool",
    [
        "ec2.authorize_security_group_ingress",
        "ec2.create_tags",
        "s3.delete_bucket_tagging",
        "ec2.describe_instances",
        "describe_security_groups",
    ],
)
def test_aws_reader_refuses_without_a_call(tool):
    reader, client, built = aws({})
    with pytest.raises(ReadRefused):
        reader.read(tool, {})
    assert built == [] and client.calls == []


def test_aws_reader_refuses_a_later_page():
    reader, client, _ = aws({})
    with pytest.raises(ReadRefused):
        reader.read("ec2.describe_tags", {"NextToken": "page-2"})
    assert client.calls == []


@pytest.mark.parametrize(
    "reply",
    [
        {"Tags": [], "NextToken": "more"},
        {"Tags": [], "IsTruncated": True},
        {"Body": b"bytes"},
        {"a": float("nan")},
        None,
    ],
)
def test_aws_partial_or_odd_reply_is_an_error(reply):
    with pytest.raises(ReadError):
        aws(reply)[0].read("ec2.describe_tags", {})


def test_aws_whole_reply_may_say_it_is_not_truncated():
    assert aws({"IsTruncated": False})[0].read("ec2.describe_tags", {}) == {"IsTruncated": False}


def test_aws_error_carries_the_code_not_the_text():
    error = RuntimeError("s3cr3t detail")
    error.response = {"Error": {"Code": "AccessDenied"}}
    with pytest.raises(ReadError) as raised:
        aws(error)[0].read("s3.get_bucket_tagging", {"Bucket": "demo"})
    assert "AccessDenied" in str(raised.value) and "s3cr3t" not in str(raised.value)
