"""Prices and the spend ledger (decision I19).

Runs are separate processes, so the file is locked for every read and append. A
reservation that is never settled counts in full.
"""

import fcntl
import json
import os
import uuid
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path

CAP = Decimal("80")
# Dollars per million tokens, input and output, checked 2026-12-25.
PRICES = {
    "claude-opus-5-6": (Decimal("4"), Decimal("20")),
    "claude-sonnet-5-6": (Decimal("2"), Decimal("10")),
    "claude-haiku-5-5": (Decimal("0.10"), Decimal("0.50")),
}
# Added to the request's bytes to bound the input tokens.
MARGIN = 2000
_CACHE_RATE = Decimal("1.25")
_MILLION = Decimal(1_000_000)


class CapReached(Exception):
    """The next request could pass the cap or this invocation's limit."""


class LedgerError(Exception):
    """The ledger cannot be read, so the total is unknown."""


def prices(model: str) -> tuple[Decimal, Decimal]:
    """Refuses an unknown model (``ValueError``)."""
    if model not in PRICES:
        raise ValueError(f"no price for model {model!r}")
    return PRICES[model]


def _plain(value: object) -> object:
    """A response's content block as JSON values, for counting its bytes."""
    dump = getattr(value, "model_dump", None)
    return dump(mode="json") if dump else vars(value)


def worst_case(model: str, request: dict) -> Decimal:
    input_price, output_price = prices(model)
    size = len(json.dumps(request, default=_plain).encode())
    return ((size + MARGIN) * input_price + request["max_tokens"] * output_price) / _MILLION


def cost(model: str, usage: object) -> Decimal:
    input_price, output_price = prices(model)
    cached = sum(
        getattr(usage, name, None) or 0
        for name in ("cache_creation_input_tokens", "cache_read_input_tokens")
    )
    return (
        usage.input_tokens * input_price
        + usage.output_tokens * output_price
        + cached * input_price * _CACHE_RATE
    ) / _MILLION


def _amount(value: object) -> Decimal:
    found = Decimal(value) if type(value) is str else None
    if found is None or not found.is_finite() or found < 0:
        raise ValueError("not an amount")
    return found


def _entries(text: str) -> dict[str, dict]:
    """Each reservation by id, with what it now counts for."""
    found: dict[str, dict] = {}
    if text and not text.endswith("\n"):
        raise LedgerError("the last line of the ledger is incomplete")
    for number, row in enumerate(text.splitlines(), 1):
        try:
            data = json.loads(row)
            if data["op"] == "reserve" and data["id"] not in found:
                found[data["id"]] = {
                    "model": data["model"],
                    "invocation": data["invocation"],
                    "usd": _amount(data["usd"]),
                }
            elif data["op"] == "settle":
                found[data["id"]]["usd"] = _amount(data["usd"])
            else:
                raise ValueError("unknown line")
        except (ValueError, KeyError, TypeError, ArithmeticError):
            raise LedgerError(f"ledger line {number} cannot be read") from None
    return found


def _sum(entries) -> Decimal:
    return sum((e["usd"] for e in entries), Decimal(0))


class Ledger:
    """``limit`` bounds what the reservations of one ``invocation`` may come to."""

    def __init__(
        self, path: Path, cap: Decimal = CAP, *, invocation: str = "", limit: Decimal | None = None
    ) -> None:
        self.path = Path(path)
        self.cap = cap
        self.invocation = invocation
        self.limit = limit

    @contextmanager
    def _locked(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a+", encoding="utf-8") as file:
            fcntl.flock(file, fcntl.LOCK_EX)
            file.seek(0)
            yield file, _entries(file.read())

    def _append(self, file, data: dict) -> None:
        file.write(json.dumps(data) + "\n")
        file.flush()
        os.fsync(file.fileno())

    def total(self) -> Decimal:
        """What has been spent or reserved. Creates nothing."""
        if not self.path.exists():
            return Decimal(0)
        with self._locked() as (_, entries):
            return _sum(entries.values())

    def reserve(self, model: str, request: dict) -> str:
        """Append the worst case, or refuse (``CapReached``) and append nothing."""
        usd = worst_case(model, request)
        with self._locked() as (file, entries):
            spent = _sum(entries.values())
            if spent + usd > self.cap:
                raise CapReached(f"the cap of ${self.cap} would be passed (at ${spent:.4f})")
            mine = _sum(e for e in entries.values() if e["invocation"] == self.invocation)
            if self.limit is not None and mine + usd > self.limit:
                raise CapReached(f"the limit of ${self.limit} would be passed (at ${mine:.4f})")
            reservation = uuid.uuid4().hex
            line = {"op": "reserve", "id": reservation, "invocation": self.invocation}
            self._append(file, {**line, "model": model, "usd": f"{usd:f}"})
            return reservation

    def settle(self, reservation: str, usage: object | None) -> Decimal:
        """Replace a reservation with its real cost; no ``usage`` means nothing."""
        with self._locked() as (file, entries):
            model = entries[reservation]["model"]
            usd = Decimal(0) if usage is None else cost(model, usage)
            self._append(file, {"op": "settle", "id": reservation, "usd": f"{usd:f}"})
            return usd
