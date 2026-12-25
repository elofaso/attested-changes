import os
import signal
import stat
from contextlib import contextmanager

import pytest

from attested_changes import Verifier
from attested_changes.keyfiles import KeyFileError, generate, load_signer, load_verifier


@pytest.fixture
def pair(tmp_path):
    return generate(tmp_path / "approver")


def mode(path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def body(pem: bytes) -> str:
    """The base64 of a PEM file: the part that must never be repeated."""
    return pem.decode().splitlines()[1]


@contextmanager
def deadline(seconds: int = 5):
    """A load that waits instead of refusing fails the test, not the run."""

    def alarm(*args):
        raise AssertionError("still waiting")

    previous = signal.signal(signal.SIGALRM, alarm)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def refused(load, path, reason: str) -> str:
    with deadline(), pytest.raises(KeyFileError, match=reason) as raised:
        load(path)
    assert str(path) in str(raised.value)
    return str(raised.value)


def test_generate_writes_a_matching_pair(tmp_path):
    previous = os.umask(0)
    try:
        private, public = generate(tmp_path / "a.b")
    finally:
        os.umask(previous)
    assert (private.name, public.name) == ("a.b.key", "a.b.pub")
    assert mode(private) == 0o600
    assert private.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    signer = load_signer(private)
    assert load_verifier(public).public_pem() == Verifier.from_signer(signer).public_pem()


@pytest.mark.parametrize("existing", ["x.key", "x.pub"])
def test_generate_writes_nothing_if_either_file_exists(tmp_path, existing):
    (tmp_path / existing).write_bytes(b"keep")
    with pytest.raises(KeyFileError, match="already exists"):
        generate(tmp_path / "x")
    assert [p.name for p in tmp_path.iterdir() if p.is_file()] == [existing]
    assert (tmp_path / existing).read_bytes() == b"keep"


@pytest.mark.parametrize("existing", ["x.key", "x.pub"])
def test_the_create_itself_is_exclusive(tmp_path, monkeypatch, existing):
    """A file that appears after the first look is still not overwritten."""
    (tmp_path / existing).write_bytes(b"keep")
    monkeypatch.setattr(os.path, "lexists", lambda path: False)
    with pytest.raises(KeyFileError, match="cannot create"):
        generate(tmp_path / "x")
    assert (tmp_path / existing).read_bytes() == b"keep"
    assert [p.name for p in tmp_path.iterdir() if p.is_file()] == [existing]


def test_generate_does_not_write_through_a_dangling_link(tmp_path):
    (tmp_path / "x.key").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(KeyFileError, match="already exists"):
        generate(tmp_path / "x")
    assert not (tmp_path / "elsewhere").exists()
    assert not (tmp_path / "x.pub").exists()


@pytest.mark.parametrize("found", [0o640, 0o604, 0o620, 0o601, 0o666])
def test_a_key_others_can_reach_is_refused(pair, found):
    private, _ = pair
    private.chmod(found)
    message = refused(load_signer, private, f"group or others have permission .mode 0{found:o}")
    assert body(private.read_bytes()) not in message


def test_a_read_only_key_is_accepted(pair):
    pair[0].chmod(0o400)
    load_signer(pair[0])


def test_a_symlink_is_refused(pair, tmp_path):
    link = tmp_path / "link.key"
    link.symlink_to(pair[0])
    refused(load_signer, link, "is a symbolic link")


@pytest.mark.parametrize("load", [load_signer, load_verifier])
def test_a_fifo_or_directory_is_refused(tmp_path, load):
    os.mkfifo(tmp_path / "fifo", 0o600)
    (tmp_path / "dir").mkdir(mode=0o700)
    refused(load, tmp_path / "fifo", "not a regular file")
    refused(load, tmp_path / "dir", "not a regular file")


@pytest.mark.parametrize("load", [load_signer, load_verifier])
def test_a_missing_file_is_refused(tmp_path, load):
    refused(load, tmp_path / "none", "cannot open: FileNotFoundError")


def test_a_key_of_another_user_is_refused(pair, monkeypatch):
    other = os.geteuid() + 1
    monkeypatch.setattr(os, "geteuid", lambda: other)
    refused(load_signer, pair[0], "not owned by the current user")


def test_a_file_that_is_no_key_is_refused_without_its_content(tmp_path):
    path = tmp_path / "junk.key"
    path.write_text("do-not-repeat-me")
    path.chmod(0o600)
    for load in (load_signer, load_verifier):
        assert "do-not-repeat-me" not in refused(load, path, "not an")


def test_a_public_key_is_not_a_private_one(pair):
    pair[1].chmod(0o600)
    refused(load_signer, pair[1], "not an unencrypted Ed25519 private key")


def test_a_private_key_given_as_public_is_refused(pair):
    private, _ = pair
    message = refused(load_verifier, private, "holds a private key")
    assert body(private.read_bytes()) not in message


def test_a_public_file_that_also_holds_a_private_key_is_refused(pair, tmp_path):
    both = tmp_path / "both.pub"
    both.write_bytes(pair[1].read_bytes() + pair[0].read_bytes())
    refused(load_verifier, both, "holds a private key")
