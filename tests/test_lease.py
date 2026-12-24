from datetime import datetime, timedelta, timezone

import pytest

from attested_changes import Lease, LeaseError
from conftest import T0, make_lease

TICK = timedelta(microseconds=1)


def test_validity_boundaries(plan):
    lease = make_lease(plan)
    assert not lease.is_valid_at(lease.issued_at - TICK)
    assert lease.is_valid_at(lease.issued_at)
    assert lease.is_valid_at(lease.expires_at - TICK)
    assert not lease.is_valid_at(lease.expires_at)


def test_round_trip(plan):
    lease = make_lease(plan)
    assert Lease.from_dict(lease.to_dict()) == lease


@pytest.mark.parametrize(
    "overrides",
    [
        {"lease_id": ""},
        {"session_id": None},
        {"issued_at": datetime(2026, 1, 1, 12, 0)},
        {"issued_at": datetime(2026, 1, 1, 12, 0, tzinfo=timezone(timedelta(hours=1)))},
        {"expires_at": T0},
        {"scope": "abc"},
        {"scope": (1,)},
    ],
)
def test_invalid_lease_rejected(plan, overrides):
    with pytest.raises(LeaseError):
        make_lease(plan, **overrides)


@pytest.mark.parametrize(
    "change",
    [
        {"extra": 1},
        {"issued_at": "soon"},
        {"issued_at": 0},
        {"expires_at": "2026-01-01T13:00:00"},
        {"scope": "abc"},
    ],
)
def test_from_dict_rejects(plan, change):
    with pytest.raises(LeaseError):
        Lease.from_dict({**make_lease(plan).to_dict(), **change})


def test_from_dict_missing_key(plan):
    d = make_lease(plan).to_dict()
    del d["ticket"]
    with pytest.raises(LeaseError, match="ticket"):
        Lease.from_dict(d)
