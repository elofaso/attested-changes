from datetime import UTC, datetime

import pytest

from attested_changes import FileTickets, TicketError, TicketRecord
from conftest import write_ticket

LEASE = "0" * 32


@pytest.fixture
def tickets(tmp_path) -> FileTickets:
    write_ticket(tmp_path)
    return FileTickets(tmp_path)


def test_get(tickets):
    assert tickets.get("CHG-0001") == TicketRecord(
        "CHG-0001",
        "approved",
        datetime(2020, 1, 1, tzinfo=UTC),
        datetime(2100, 1, 1, tzinfo=UTC),
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"id": "CHG-0002"},
        {"status": ""},
        {"status": None},
        {"window_start": "2020-01-01T00:00:00"},
        {"window_start": "soon"},
        {"window_end": 5},
        {"window_end": "2019-01-01T00:00:00+00:00"},
        {"extra": 1},
    ],
)
def test_malformed_record(tmp_path, overrides):
    write_ticket(tmp_path, **overrides)
    with pytest.raises(TicketError):
        FileTickets(tmp_path).get("CHG-0001")


@pytest.mark.parametrize("content", [b"", b"[]", b"{", b"\xff"])
def test_unreadable_record(tmp_path, content):
    (tmp_path / "CHG-0001.json").write_bytes(content)
    with pytest.raises(TicketError):
        FileTickets(tmp_path).get("CHG-0001")


@pytest.mark.parametrize("ticket", ["CHG-0002", "../CHG-0001", "chg-0001", "", None])
def test_missing_or_bad_id(tickets, ticket):
    with pytest.raises(TicketError):
        tickets.get(ticket)


def test_verdict_is_written_once(tickets):
    assert tickets.get_verdict("CHG-0001", LEASE) is None
    tickets.add_verdict("CHG-0001", LEASE, "first", "passed")
    with pytest.raises(TicketError, match="already"):
        tickets.add_verdict("CHG-0001", LEASE, "second", "failed")
    assert tickets.get_verdict("CHG-0001", LEASE) == "first"
    folder = tickets.directory / "CHG-0001.verdicts"
    assert [p.name for p in folder.iterdir()] == [f"{LEASE}.json"]


@pytest.mark.parametrize("ticket, lease_id", [("../x", LEASE), ("CHG-0001", "../x")])
def test_verdict_ids_are_checked(tickets, ticket, lease_id):
    with pytest.raises(TicketError):
        tickets.add_verdict(ticket, lease_id, "t", "s")
    with pytest.raises(TicketError):
        tickets.get_verdict(ticket, lease_id)


def test_malformed_verdict_file(tickets):
    tickets.add_verdict("CHG-0001", LEASE, "t", "s")
    (tickets.directory / "CHG-0001.verdicts" / f"{LEASE}.json").write_text("{}")
    with pytest.raises(TicketError):
        tickets.get_verdict("CHG-0001", LEASE)
