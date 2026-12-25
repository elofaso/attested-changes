import json
import os
import stat

import pytest

from attested_changes import (
    Entry,
    EvidenceError,
    EvidenceLog,
    EvidenceStore,
    Signer,
    Verifier,
    canonical_json,
    verify_anchor,
    verify_chain,
)
from conftest import T0

LEASE = "0" * 32
OTHER = "1" * 32


def filled(tmp_path, name=LEASE, count=4) -> EvidenceStore:
    store = EvidenceStore(tmp_path)
    log = store.create(name)
    for i in range(count):
        log.append("admit", {"n": i}, T0)
    return store


def rewrite(path, lines):
    path.write_bytes(b"".join(line + b"\n" for line in lines))


def lines_of(path):
    return path.read_bytes().splitlines()


def anchor(entries, count=None, name=LEASE):
    signer = Signer.generate()
    count = len(entries) if count is None else count
    token = signer.sign(
        "verdict",
        {"lease_id": name, "log_count": count, "log_head": entries[count - 1].hash},
    )
    return token, Verifier.from_signer(signer)


def test_chain_round_trip(tmp_path):
    store = filled(tmp_path)
    entries = store.read(LEASE)
    verify_chain(entries, LEASE)
    assert [e.seq for e in entries] == [0, 1, 2, 3]
    assert lines_of(store.path(LEASE))[1] == canonical_json(entries[1].to_dict())
    assert stat.S_IMODE(store.path(LEASE).stat().st_mode) == 0o600


def edit(lines):
    found = json.loads(lines[2])
    found["data"]["n"] = 99
    return [*lines[:2], canonical_json(found), *lines[3:]]


@pytest.mark.parametrize(
    "change, bad",
    [
        (edit, 2),
        (lambda lines: [lines[0], *lines[2:]], 1),
        (lambda lines: [lines[0], lines[2], lines[1], lines[3]], 1),
        (lambda lines: [*lines[:2], lines[1], *lines[2:]], 2),
        (lambda lines: lines[1:], 0),
    ],
    ids=["edit", "delete", "reorder", "duplicate", "cut-start"],
)
def test_tampering_is_named(tmp_path, change, bad):
    store = filled(tmp_path)
    rewrite(store.path(LEASE), change(lines_of(store.path(LEASE))))
    with pytest.raises(EvidenceError, match=f"entry {bad}"):
        verify_chain(store.read(LEASE), LEASE)


def test_swapped_files_do_not_verify(tmp_path):
    store = filled(tmp_path)
    other = store.create(OTHER)
    other.append("admit", {"n": 0}, T0)
    first, second = store.path(LEASE), store.path(OTHER)
    content = first.read_bytes()
    first.write_bytes(second.read_bytes())
    second.write_bytes(content)
    for name in (LEASE, OTHER):
        with pytest.raises(EvidenceError, match="entry 0"):
            verify_chain(store.read(name), name)


def test_truncation_passes_the_chain_and_fails_the_anchor(tmp_path):
    store = filled(tmp_path)
    token, verifier = anchor(store.read(LEASE))
    assert verify_anchor(store.read(LEASE), LEASE, token, verifier)["log_count"] == 4
    rewrite(store.path(LEASE), lines_of(store.path(LEASE))[:-1])
    verify_chain(store.read(LEASE), LEASE)
    with pytest.raises(EvidenceError, match="log_count"):
        verify_anchor(store.read(LEASE), LEASE, token, verifier)


def test_full_rewrite_passes_the_chain_and_fails_the_anchor(tmp_path):
    store = filled(tmp_path)
    token, verifier = anchor(store.read(LEASE))
    store.path(LEASE).unlink()
    log = store.create(LEASE)
    for i in (0, 1, 7, 3):
        log.append("admit", {"n": i}, T0)
    verify_chain(store.read(LEASE), LEASE)
    with pytest.raises(EvidenceError, match="log_head"):
        verify_anchor(store.read(LEASE), LEASE, token, verifier)


def test_anchor_covers_up_to_its_count_only(tmp_path):
    store = filled(tmp_path)
    token, verifier = anchor(store.read(LEASE), count=2)
    verify_anchor(store.read(LEASE), LEASE, token, verifier)
    with pytest.raises(EvidenceError, match="SignatureError"):
        verify_anchor(store.read(LEASE), LEASE, token, Verifier.from_signer(Signer.generate()))
    other, other_verifier = anchor(store.read(LEASE), name=OTHER)
    with pytest.raises(EvidenceError, match="another lease"):
        verify_anchor(store.read(LEASE), LEASE, other, other_verifier)


def test_failing_fsync_leaves_nothing(tmp_path, monkeypatch):
    log = EvidenceStore(tmp_path).create(LEASE)
    log.append("admit", {}, T0)
    before = log.path.read_bytes()
    real, calls = os.fsync, []

    def once(fd):
        calls.append(fd)
        if len(calls) == 1:
            raise OSError("disk")
        real(fd)

    monkeypatch.setattr(os, "fsync", once)
    with pytest.raises(EvidenceError):
        log.append("admit", {}, T0)
    assert log.path.read_bytes() == before
    log.append("admit", {}, T0)
    verify_chain(EvidenceStore(tmp_path).read(LEASE), LEASE)


def half_write(monkeypatch):
    real, calls = os.write, []

    def write(fd, data):
        calls.append(fd)
        if len(calls) == 1:
            return real(fd, bytes(data[: len(data) // 2]))
        raise OSError("disk full")

    monkeypatch.setattr(os, "write", write)


def test_write_failing_halfway_leaves_a_readable_log(tmp_path, monkeypatch):
    store = EvidenceStore(tmp_path)
    log = store.create(LEASE)
    log.append("admit", {"n": 0}, T0)
    with monkeypatch.context() as patch:
        half_write(patch)
        with pytest.raises(EvidenceError):
            log.append("admit", {"n": 1}, T0)
    assert len(store.read(LEASE)) == 1
    log.append("admit", {"n": 2}, T0)
    verify_chain(store.read(LEASE), LEASE)


def test_failed_truncation_stops_the_log(tmp_path, monkeypatch):
    log = EvidenceStore(tmp_path).create(LEASE)
    log.append("admit", {}, T0)

    def broken(*args):
        raise OSError("disk")

    with monkeypatch.context() as patch:
        half_write(patch)
        patch.setattr(os, "ftruncate", broken)
        with pytest.raises(EvidenceError):
            log.append("admit", {}, T0)
    with pytest.raises(EvidenceError, match="failed earlier"):
        log.append("admit", {}, T0)


def test_file_changed_under_the_log_is_refused(tmp_path):
    store = filled(tmp_path, count=0)
    log = EvidenceLog(store.path(LEASE), LEASE)
    log.append("admit", {}, T0)
    log.path.write_bytes(b"")
    with pytest.raises(EvidenceError, match="changed on disk"):
        log.append("admit", {}, T0)


def test_reading_back_returns_what_was_written(tmp_path):
    log = EvidenceStore(tmp_path).create(LEASE)
    assert log.read_unchanged() == ()
    first = log.append("admit", {"n": 0}, T0)
    assert log.read_unchanged() == (first,)
    assert EvidenceLog(log.path, LEASE).read_unchanged() == (first,)


def shorter(path):
    path.unlink()
    EvidenceLog(path, LEASE).append("admit", {"n": 0}, T0)


def same_size(path):
    size = path.stat().st_size
    path.unlink()
    log = EvidenceLog(path, LEASE)
    log.append("admit", {"n": 7}, T0)
    log.append("admit", {"n": 1}, T0)
    assert path.stat().st_size == size


@pytest.mark.parametrize("change", [shorter, same_size, lambda path: path.unlink()])
def test_reading_back_refuses_another_log(tmp_path, change):
    log = EvidenceStore(tmp_path).create(LEASE)
    log.append("admit", {"n": 0}, T0)
    log.append("admit", {"n": 1}, T0)
    change(log.path)
    with pytest.raises(EvidenceError, match="changed on disk"):
        log.read_unchanged()


def test_reading_back_refuses_a_file_it_did_not_create(tmp_path):
    log = EvidenceStore(tmp_path).create(LEASE)
    log.path.write_bytes(b"")
    with pytest.raises(EvidenceError, match="changed on disk"):
        log.read_unchanged()


def test_new_log_is_created_exclusively(tmp_path):
    store = EvidenceStore(tmp_path)
    log = store.create(LEASE)
    log.path.write_bytes(b"")
    with pytest.raises(EvidenceError):
        log.append("admit", {}, T0)
    with pytest.raises(EvidenceError, match="already has a log"):
        store.create(LEASE)


def test_unserializable_data_does_not_break_the_log(tmp_path):
    log = EvidenceStore(tmp_path).create(LEASE)
    with pytest.raises(EvidenceError, match="serialized"):
        log.append("admit", {"a": "\ud800"}, T0)
    log.append("admit", {"a": "\u2028"}, T0)
    assert EvidenceStore(tmp_path).read(LEASE)[0].data == {"a": "\u2028"}


@pytest.mark.parametrize(
    "lease_id", ["", "service", "../x", "A" * 32, "0" * 31, "0" * 33, "0" * 32 + "\n", None]
)
def test_only_a_lease_id_names_a_file(tmp_path, lease_id):
    store = EvidenceStore(tmp_path)
    for use in (store.create, store.read, store.path):
        with pytest.raises(EvidenceError):
            use(lease_id)


def test_service_log_is_continued(tmp_path):
    EvidenceStore(tmp_path).service.append("issue_refused", {}, T0)
    EvidenceStore(tmp_path).service.append("issue_refused", {}, T0)
    path = tmp_path / "service.jsonl"
    entries = [Entry.from_dict(json.loads(line)) for line in lines_of(path)]
    verify_chain(entries, "service")
    assert len(entries) == 2


@pytest.mark.parametrize(
    "damage", [lambda data: data[:-5], lambda data: data.replace(b"refused", b"allowed")]
)
def test_bad_service_log_stops_construction(tmp_path, damage):
    EvidenceStore(tmp_path).service.append("issue_refused", {}, T0)
    path = tmp_path / "service.jsonl"
    path.write_bytes(damage(path.read_bytes()))
    with pytest.raises(EvidenceError):
        EvidenceStore(tmp_path)
