"""Hash-chained JSONL evidence log (decisions E, I3, I6).

One chain per lease in ``<lease_id>.jsonl``, plus ``service.jsonl`` for events
that belong to no lease. An entry's ``hash`` covers its other five fields, and
the first ``prev`` covers the chain's name, so a chain cannot be passed off as
another's.

Enforced: ``append`` returns only after the entry is written and fsynced;
``verify_chain`` refuses a changed, missing, reordered or duplicated entry and a
wrong name; ``verify_anchor`` also refuses a log that no longer holds the hash a
verdict signed; ``EvidenceLog.read_unchanged`` refuses a log that is not what
that object last wrote.

Not enforced: nothing stops a write to the files. The chain alone does not show
a full rewrite or a cut-off end. Only the object that wrote a log remembers its
head, so a new process accepts a log rewritten before it opened it.
``service.jsonl`` is never anchored. One process per directory.
"""

import json
import os
import re
import threading
from collections.abc import Sequence
from dataclasses import asdict, dataclass, fields
from datetime import datetime
from pathlib import Path
from typing import Any

from .canonical import canonical_json, sha256_hex
from .signing import Verifier

SERVICE_CHAIN = "service"
_VERSION = "attested-changes/evidence/v1"
_LEASE_ID_RE = re.compile(r"[0-9a-f]{32}")


class EvidenceError(Exception):
    """The log could not be written, read or verified."""


@dataclass(frozen=True)
class Entry:
    seq: int
    time: str
    type: str
    data: dict
    prev: str
    hash: str

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Any) -> "Entry":
        """Refuse (``EvidenceError``) unknown or missing keys and wrong types."""
        kinds = {f.name: f.type for f in fields(cls)}
        if type(d) is not dict or sorted(d) != sorted(kinds):
            raise EvidenceError(f"entry: must hold exactly the keys {', '.join(kinds)}")
        for name, kind in kinds.items():
            if type(d[name]) is not kind:
                raise EvidenceError(f"entry.{name}: must be {kind.__name__}")
        return cls(**d)


def _genesis(name: str) -> str:
    return sha256_hex(f"{_VERSION}\n{name}".encode())


def _digest(seq: int, time: str, type_: str, data: dict, prev: str) -> str:
    return sha256_hex(
        canonical_json({"seq": seq, "time": time, "type": type_, "data": data, "prev": prev})
    )


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key in JSON object")
    return result


def _read(path: Path) -> tuple[tuple[Entry, ...], int]:
    """The entries and the file's size. Refuses any line that is not a whole entry."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise EvidenceError(f"cannot read the log: {type(exc).__name__}") from exc
    *lines, rest = data.split(b"\n")
    if rest:
        raise EvidenceError(f"entry {len(lines)}: incomplete line")
    return tuple(_parse(line, seq) for seq, line in enumerate(lines)), len(data)


def _parse(line: bytes, seq: int) -> Entry:
    try:
        return Entry.from_dict(json.loads(line.decode("utf-8"), object_pairs_hook=_unique_keys))
    except (ValueError, RecursionError, EvidenceError) as exc:
        raise EvidenceError(f"entry {seq}: not readable: {type(exc).__name__}") from exc


def verify_chain(entries: Sequence[Entry], name: str) -> None:
    """Raise ``EvidenceError`` naming the first bad seq of the chain called ``name``."""
    prev = _genesis(name)
    for seq, entry in enumerate(entries):
        try:
            good = (
                entry.seq == seq
                and entry.prev == prev
                and entry.hash == _digest(entry.seq, entry.time, entry.type, entry.data, prev)
            )
        except Exception:  # fail closed: an entry that cannot be hashed is bad
            good = False
        if not good:
            raise EvidenceError(f"entry {seq}: does not follow the chain {name!r}")
        prev = entry.hash


def verify_anchor(
    entries: Sequence[Entry], name: str, verdict_token: str, verifier: Verifier
) -> dict:
    """Verify the chain against a signed verdict and return the verdict.

    Refuses (``EvidenceError``) a bad chain, a bad signature, a verdict for
    another lease, and a log without the signed ``log_head`` at ``log_count``.
    Entries after that position are not covered by the verdict.
    """
    verify_chain(entries, name)
    try:
        payload = verifier.verify(verdict_token, "verdict")
    except Exception as exc:
        raise EvidenceError(f"verdict: {type(exc).__name__}: {exc}") from exc
    if payload.get("lease_id") != name:
        raise EvidenceError("verdict: is for another lease")
    count = payload.get("log_count")
    if type(count) is not int or not 1 <= count <= len(entries):
        raise EvidenceError(f"log_count: the log holds {len(entries)} entries, not {count!r}")
    if entries[count - 1].hash != payload.get("log_head"):
        raise EvidenceError(f"entry {count - 1}: is not the signed log_head")
    return payload


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class EvidenceLog:
    """Appends to one chain."""

    def __init__(self, path: str | Path, name: str) -> None:
        """Continue an existing file; refuses (``EvidenceError``) one that does not verify."""
        self.path = Path(path)
        self.name = name
        self._lock = threading.Lock()
        self._seq, self._head, self._size = 0, _genesis(name), 0
        self._create = True
        self._directory_synced = False
        self._broken = False
        if os.path.lexists(self.path):
            entries, self._size = _read(self.path)
            verify_chain(entries, name)
            if entries:
                self._seq, self._head = len(entries), entries[-1].hash
            self._create = False
            self._directory_synced = True

    def read_unchanged(self) -> tuple[Entry, ...]:
        """The entries on disk, if they are what this object last wrote or opened.

        Refuses (``EvidenceError``) a log that cannot be read or does not verify,
        one whose entry count, last hash or size differs, one that has vanished,
        and one that appeared before this object created it. A log never written
        and not on disk is empty.
        """
        with self._lock:
            exists = os.path.lexists(self.path)
            if self._create and not exists:
                return ()
            if self._create or not exists:
                raise EvidenceError("the log changed on disk")
            entries, size = _read(self.path)
            verify_chain(entries, self.name)
            head = entries[-1].hash if entries else _genesis(self.name)
            if (len(entries), head, size) != (self._seq, self._head, self._size):
                raise EvidenceError("the log changed on disk")
            return entries

    def append(self, type: str, data: dict, at: datetime) -> Entry:
        """Write one entry and fsync it before returning.

        On failure raise ``EvidenceError`` with the file cut back to the last
        good entry; if that fails too, refuse every later append. A file whose
        size changed under this object is refused.
        """
        with self._lock:
            if self._broken:
                raise EvidenceError("the log failed earlier; nothing more is appended")
            try:
                time = at.isoformat()
                digest = _digest(self._seq, time, type, data, self._head)
                entry = Entry(self._seq, time, type, data, self._head, digest)
                line = canonical_json(entry.to_dict()) + b"\n"
            except Exception as exc:
                raise EvidenceError(f"entry cannot be serialized: {exc.__class__.__name__}") from exc
            flags = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW
            if self._create:
                flags |= os.O_CREAT | os.O_EXCL
            try:
                fd = os.open(self.path, flags, 0o600)
            except OSError as exc:
                raise EvidenceError(f"cannot open the log: {exc.__class__.__name__}") from exc
            self._create = False
            try:
                if os.fstat(fd).st_size != self._size:
                    raise EvidenceError("the log changed on disk")
                try:
                    _write_all(fd, line)
                    os.fsync(fd)
                    if not self._directory_synced:
                        _sync_directory(self.path.parent)
                        self._directory_synced = True
                except BaseException as exc:
                    self._rewind(fd)
                    if not isinstance(exc, Exception):
                        raise
                    raise EvidenceError(f"cannot write the log: {exc.__class__.__name__}") from exc
            finally:
                os.close(fd)
            self._seq, self._head = self._seq + 1, entry.hash
            self._size += len(line)
            return entry

    def _rewind(self, fd: int) -> None:
        try:
            os.ftruncate(fd, self._size)
            os.fsync(fd)
        except BaseException:
            self._broken = True


class EvidenceStore:
    """The logs in one directory."""

    def __init__(self, directory: str | Path) -> None:
        """Refuses (``EvidenceError``) an existing ``service.jsonl`` that does not verify."""
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.service = EvidenceLog(self.directory / f"{SERVICE_CHAIN}.jsonl", SERVICE_CHAIN)

    def path(self, lease_id: str) -> Path:
        """Refuses (``EvidenceError``) anything but 32 lowercase hex characters."""
        if type(lease_id) is not str or not _LEASE_ID_RE.fullmatch(lease_id):
            raise EvidenceError("lease_id: must be 32 lowercase hex characters")
        return self.directory / f"{lease_id}.jsonl"

    def create(self, lease_id: str) -> EvidenceLog:
        """A new lease's log. Refuses (``EvidenceError``) one that already exists."""
        path = self.path(lease_id)
        if os.path.lexists(path):
            raise EvidenceError("the lease already has a log")
        return EvidenceLog(path, lease_id)

    def read(self, lease_id: str) -> tuple[Entry, ...]:
        """The entries as they are on disk; the chain is not verified here."""
        return _read(self.path(lease_id))[0]

    def used_approvals(self) -> set[str]:
        """The approval token of every lease that was issued, for a restarted service.

        Only the first entry has to verify, so a log damaged later still counts.
        Left out: a log whose first line was never finished, because nothing was
        issued before that write returned, and an intact log that says the mint
        failed. Refuses (``EvidenceError``) a first entry that does not verify.
        """
        found = set()
        for path in self.directory.glob("*.jsonl"):
            name = path.stem
            if not _LEASE_ID_RE.fullmatch(name):
                continue
            try:
                with path.open("rb") as file:
                    line = file.readline()
            except OSError as exc:
                raise EvidenceError(f"{path.name}: {type(exc).__name__}") from exc
            if not line.endswith(b"\n"):
                continue
            try:
                first = _parse(line, 0)
                verify_chain([first], name)
                token = first.data.get("approval_token")
                if first.type != "issued" or type(token) is not str:
                    raise EvidenceError("entry 0: is not an 'issued' entry")
            except EvidenceError as exc:
                raise EvidenceError(f"{path.name}: {exc}") from exc
            if not self._mint_failed(name):
                found.add(token)
        return found

    def _mint_failed(self, lease_id: str) -> bool:
        try:
            entries = self.read(lease_id)
            verify_chain(entries, lease_id)
        except EvidenceError:
            return False
        return (
            len(entries) == 2
            and entries[1].type == "ended"
            and entries[1].data == {"reason": "mint_failed"}
        )
