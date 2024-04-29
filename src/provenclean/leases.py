"""Per-IP interval index over DHCP leases and static assignments."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass
from typing import NamedTuple

from .dataio import Dataset
from .timeutil import iso


class LeaseRecord(NamedTuple):
    ip: str
    mac: str
    start: int
    end: int  # exclusive
    source: str  # "dhcp" or "static"


@dataclass(frozen=True)
class Segment:
    """A stretch of time during which exactly one MAC held an address: [start, end)."""

    start: int
    end: int
    mac: str
    source: str


@dataclass(frozen=True)
class Match:
    """Result of looking up a scan interval: `covered`, `ambiguous` or `none`."""

    kind: str
    segment: Segment | None = None


def _sort_key(record: LeaseRecord) -> tuple[int, int, str, str]:
    return (record.start, record.end, record.mac, record.source)


def _flatten(records: list[LeaseRecord]) -> list[Segment]:
    """Resolve overlaps: at every instant the active record with the latest start wins."""
    points = sorted({r.start for r in records} | {r.end for r in records})
    segments: list[Segment] = []
    for left, right in zip(points, points[1:], strict=False):
        active = [r for r in records if r.start <= left and r.end >= right]
        if active:
            winner = max(active, key=_sort_key)
            segments.append(Segment(left, right, winner.mac, winner.source))
    return segments


def _merge(segments: list[Segment]) -> list[Segment]:
    """Join back-to-back segments held by the same MAC: a renewal is not a change of holder."""
    merged: list[Segment] = []
    for segment in segments:
        if merged and merged[-1].end == segment.start and merged[-1].mac == segment.mac:
            previous = merged[-1]
            merged[-1] = Segment(previous.start, segment.end, previous.mac, previous.source)
        else:
            merged.append(segment)
    return merged


class LeaseIndex:
    """Sorted, non-overlapping segments per IP with bisect lookup."""

    def __init__(self, records: Iterable[LeaseRecord]) -> None:
        by_ip: dict[str, list[LeaseRecord]] = {}
        for record in records:
            by_ip.setdefault(record.ip, []).append(record)
        self.warnings: list[str] = []
        self._segments: dict[str, list[Segment]] = {}
        self._starts: dict[str, list[int]] = {}
        for ip in sorted(by_ip):
            ordered = sorted(by_ip[ip], key=_sort_key)
            overlapped = self._detect_overlaps(ip, ordered)
            segments = (
                _flatten(ordered)
                if overlapped
                else [Segment(r.start, r.end, r.mac, r.source) for r in ordered]
            )
            segments = _merge(segments)
            self._segments[ip] = segments
            self._starts[ip] = [s.start for s in segments]
        self.warnings.sort()

    def _detect_overlaps(self, ip: str, ordered: list[LeaseRecord]) -> bool:
        overlapped = False
        reach = ordered[0]
        for record in ordered[1:]:
            if record.start < reach.end:
                overlapped = True
                self.warnings.append(
                    f"overlapping leases for {ip}: {record.mac} from {iso(record.start)} "
                    f"overlaps {reach.mac} until {iso(reach.end)}; the later start wins"
                )
            if record.end > reach.end:
                reach = record
        return overlapped

    def holder_at(self, ip: str, ts: int) -> Segment | None:
        starts = self._starts.get(ip)
        if not starts:
            return None
        position = bisect_right(starts, ts) - 1
        if position >= 0:
            segment = self._segments[ip][position]
            if ts < segment.end:
                return segment
        return None

    def match(self, ip: str, start: int, end: int) -> Match:
        """Which single holder covers the whole scan [start, end]?

        `covered` when one segment contains both instants, `none` when no segment touches the
        scan, `ambiguous` when the scan overlaps a change of holder or a gap in the log.

        The scan end is an instant and a lease is [start, end), so a scan that ends exactly at the
        lease end is not covered by that lease, even when no later lease follows: it is `ambiguous`.
        """
        if end < start:
            raise ValueError("scan end is before scan start")
        segments = self._segments.get(ip)
        if not segments:
            return Match("none")
        holder = self.holder_at(ip, start)
        if holder is not None and end < holder.end:
            return Match("covered", holder)
        if holder is None and not any(s.start <= end and s.end > start for s in segments):
            return Match("none")
        return Match("ambiguous")


def build_index(data: Dataset) -> LeaseIndex:
    records = [
        LeaseRecord(r.ip, r.mac, r.start, r.end, "dhcp")
        for r in data.leases.itertuples(index=False)
    ]
    records += [
        LeaseRecord(r.ip, r.mac, r.start, r.end, "static")
        for r in data.static.itertuples(index=False)
    ]
    return LeaseIndex(records)


def current_holders(data: Dataset, until: int | None = None) -> dict[str, str]:
    """The naive view: the MAC of the record with the latest start for each IP.

    With `until` (an epoch second, exclusive) records starting at or after it are ignored, so the
    naive join sees the address book as it stood at the end of the analysis window.
    """
    best: dict[str, tuple[int, int, str]] = {}
    for frame in (data.leases, data.static):
        for r in frame.itertuples(index=False):
            if until is not None and r.start >= until:
                continue
            key = (r.start, r.end, r.mac)
            if r.ip not in best or key > best[r.ip]:
                best[r.ip] = key
    return {ip: key[2] for ip, key in best.items()}
