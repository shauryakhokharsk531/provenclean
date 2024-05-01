"""UTC epoch helpers and the analysis window."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta

DAY = 86400
FAR_FUTURE = 253402300799  # 9999-12-31T23:59:59Z, used for open-ended static assignments
LOOKBACK_DAYS = 90


def parse_timestamp(value: str) -> int:
    """Parse an ISO 8601 timestamp to UTC epoch seconds. Naive values are taken as UTC."""
    parsed = datetime.fromisoformat(value.strip())
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return int(parsed.astimezone(UTC).timestamp())


def iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def day_epoch(day: date) -> int:
    return int(datetime(day.year, day.month, day.day, tzinfo=UTC).timestamp())


@dataclass(frozen=True)
class Window:
    """Half-open analysis window [start, end). `end` is the start of the day after `as_of`."""

    as_of: date
    days: int
    start: int
    end: int
    lookback_start: int

    @classmethod
    def from_as_of(cls, as_of: date, days: int) -> Window:
        if days < 1:
            raise ValueError("window-days must be at least 1")
        end = day_epoch(as_of + timedelta(days=1))
        return cls(
            as_of=as_of,
            days=days,
            start=end - days * DAY,
            end=end,
            lookback_start=end - LOOKBACK_DAYS * DAY,
        )
