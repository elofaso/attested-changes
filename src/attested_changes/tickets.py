"""Ticket adapter (decision C): read a change record, write a verdict back.

The lease service is given only a ``TicketReader``; the verifier also writes.

Enforced by ``FileTickets``: a ticket or lease id is checked before it is used in
a path; a verdict is created once and never overwritten.

Not enforced: who edits the files. Anyone who can write the directory can approve
a ticket, delete a verdict, or place a file that blocks the real one. The split
between reader and writer is by type only; it is not a permission.
"""

import json
import os
import re
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Protocol

_TICKET_RE = re.compile(r"[A-Z][A-Z0-9]+-[0-9]+")
_LEASE_ID_RE = re.compile(r"[0-9a-f]{32}")
_KEYS = ("id", "status", "window_start", "window_end")


class TicketError(Exception):
    """A record or verdict is missing, unreadable or malformed."""


@dataclass(frozen=True)
class TicketRecord:
    id: str
    status: str
    window_start: datetime
    window_end: datetime

    def __post_init__(self) -> None:
        """Refuse empty text, naive or non-UTC times and an empty window."""
        for name in ("id", "status"):
            value = getattr(self, name)
            if type(value) is not str or not value:
                raise TicketError(f"{name}: must be a non-empty string")
        for name in ("window_start", "window_end"):
            value = getattr(self, name)
            if not isinstance(value, datetime) or value.utcoffset() != timedelta(0):
                raise TicketError(f"{name}: must be a timezone-aware UTC datetime")
        if self.window_end <= self.window_start:
            raise TicketError("window_end: must be after window_start")


class TicketReader(Protocol):
    def get(self, ticket: str) -> TicketRecord: ...


class TicketWriter(Protocol):
    def add_verdict(self, ticket: str, lease_id: str, token: str, summary: str) -> None: ...

    def get_verdict(self, ticket: str, lease_id: str) -> str | None: ...


class FileTickets:
    """``<ticket>.json`` holds a record; ``<ticket>.verdicts/<lease_id>.json`` a verdict."""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)

    def get(self, ticket: str) -> TicketRecord:
        """Refuses (``TicketError``) a missing or malformed record, or one with another id."""
        found = self._load(self.directory / f"{self._ticket(ticket)}.json")
        if found is None:
            raise TicketError("no such ticket")
        if sorted(found) != sorted(_KEYS):
            raise TicketError(f"record: must hold exactly the keys {', '.join(_KEYS)}")
        if found["id"] != ticket:
            raise TicketError("id: differs from the file name")
        try:
            start = datetime.fromisoformat(found["window_start"])
            end = datetime.fromisoformat(found["window_end"])
        except (TypeError, ValueError) as exc:
            raise TicketError("window: must be ISO 8601 strings") from exc
        return TicketRecord(found["id"], found["status"], start, end)

    def add_verdict(self, ticket: str, lease_id: str, token: str, summary: str) -> None:
        """Refuses (``TicketError``) a second verdict for a lease."""
        path = self._verdict_path(ticket, lease_id)
        data = json.dumps({"token": token, "summary": summary}).encode("ascii")
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            # Written aside, then linked: the verdict appears whole or not at all,
            # and linking refuses to replace an existing one.
            with tempfile.NamedTemporaryFile(dir=path.parent, suffix=".tmp") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
                os.link(file.name, path)
            fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except FileExistsError as exc:
            raise TicketError("the ticket already holds a verdict for this lease") from exc
        except OSError as exc:
            raise TicketError(f"cannot write the verdict: {type(exc).__name__}") from exc

    def get_verdict(self, ticket: str, lease_id: str) -> str | None:
        """The stored token, or None. Says nothing about who signed it."""
        found = self._load(self._verdict_path(ticket, lease_id))
        if found is None:
            return None
        if type(found.get("token")) is not str:
            raise TicketError("verdict: has no token")
        return found["token"]

    def _ticket(self, ticket: str) -> str:
        if type(ticket) is not str or not _TICKET_RE.fullmatch(ticket):
            raise TicketError("ticket: not a ticket id")
        return ticket

    def _verdict_path(self, ticket: str, lease_id: str) -> Path:
        if type(lease_id) is not str or not _LEASE_ID_RE.fullmatch(lease_id):
            raise TicketError("lease_id: must be 32 lowercase hex characters")
        return self.directory / f"{self._ticket(ticket)}.verdicts" / f"{lease_id}.json"

    def _load(self, path: Path) -> dict | None:
        try:
            found = json.loads(path.read_bytes())
        except FileNotFoundError:
            return None
        except (OSError, ValueError, RecursionError) as exc:
            raise TicketError(f"cannot read {path.name}: {type(exc).__name__}") from exc
        if type(found) is not dict:
            raise TicketError(f"{path.name}: must be an object")
        return found
