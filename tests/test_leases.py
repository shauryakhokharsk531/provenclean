from __future__ import annotations

from provenclean.leases import LeaseIndex, LeaseRecord
from provenclean.timeutil import parse_timestamp as t

IP = "10.2.3.4"
A, B = "aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"


def day_night_index() -> LeaseIndex:
    """A holds 09:00-21:00, B holds 21:00-09:00 the next morning."""
    return LeaseIndex(
        [
            LeaseRecord(IP, A, t("2026-11-10T09:00:00Z"), t("2026-11-10T21:00:00Z"), "dhcp"),
            LeaseRecord(IP, B, t("2026-11-10T21:00:00Z"), t("2026-11-11T09:00:00Z"), "dhcp"),
        ]
    )


def test_scan_inside_first_lease_goes_to_a() -> None:
    match = day_night_index().match(IP, t("2026-11-10T20:00:00Z"), t("2026-11-10T20:10:00Z"))
    assert (match.kind, match.segment.mac) == ("covered", A)


def test_scan_inside_second_lease_goes_to_b() -> None:
    match = day_night_index().match(IP, t("2026-11-10T21:05:00Z"), t("2026-11-10T21:20:00Z"))
    assert (match.kind, match.segment.mac) == ("covered", B)


def test_scan_across_the_change_is_ambiguous() -> None:
    match = day_night_index().match(IP, t("2026-11-10T20:55:00Z"), t("2026-11-10T21:10:00Z"))
    assert match.kind == "ambiguous" and match.segment is None


def test_scan_starting_exactly_at_the_boundary_belongs_to_the_new_holder() -> None:
    match = day_night_index().match(IP, t("2026-11-10T21:00:00Z"), t("2026-11-10T21:10:00Z"))
    assert (match.kind, match.segment.mac) == ("covered", B)


def test_unknown_ip_and_uncovered_time_are_none() -> None:
    index = day_night_index()
    assert index.match("10.9.9.9", 0, 10).kind == "none"
    assert index.match(IP, t("2026-11-12T00:00:00Z"), t("2026-11-12T00:05:00Z")).kind == "none"
    assert index.holder_at(IP, t("2026-11-10T08:59:59Z")) is None


def test_renewal_by_the_same_mac_is_not_a_change_of_holder() -> None:
    index = LeaseIndex(
        [
            LeaseRecord(IP, A, t("2026-11-10T09:00:00Z"), t("2026-11-11T09:00:00Z"), "dhcp"),
            LeaseRecord(IP, A, t("2026-11-11T09:00:00Z"), t("2026-11-12T09:00:00Z"), "dhcp"),
        ]
    )
    match = index.match(IP, t("2026-11-11T08:58:00Z"), t("2026-11-11T09:03:00Z"))
    assert (match.kind, match.segment.mac) == ("covered", A)


def test_gap_between_leases_makes_a_spanning_scan_ambiguous() -> None:
    index = LeaseIndex(
        [
            LeaseRecord(IP, A, t("2026-11-10T09:00:00Z"), t("2026-11-10T10:00:00Z"), "dhcp"),
            LeaseRecord(IP, A, t("2026-11-10T11:00:00Z"), t("2026-11-10T12:00:00Z"), "dhcp"),
        ]
    )
    assert index.match(IP, t("2026-11-10T09:50:00Z"), t("2026-11-10T11:10:00Z")).kind == "ambiguous"


def test_overlapping_leases_resolve_to_the_later_start_and_warn() -> None:
    index = LeaseIndex(
        [
            LeaseRecord(IP, A, t("2026-11-10T09:00:00Z"), t("2026-11-10T21:00:00Z"), "dhcp"),
            LeaseRecord(IP, B, t("2026-11-10T18:00:00Z"), t("2026-11-11T06:00:00Z"), "dhcp"),
        ]
    )
    assert len(index.warnings) == 1 and IP in index.warnings[0]
    assert index.holder_at(IP, t("2026-11-10T17:59:59Z")).mac == A
    assert index.holder_at(IP, t("2026-11-10T19:00:00Z")).mac == B
    assert index.holder_at(IP, t("2026-11-10T20:30:00Z")).mac == B  # the later lease wins
    assert index.holder_at(IP, t("2026-11-11T05:00:00Z")).mac == B


def test_static_assignment_is_indexed_like_a_lease() -> None:
    index = LeaseIndex([LeaseRecord("10.10.0.5", A, 0, 10**9, "static")])
    match = index.match("10.10.0.5", 100, 700)
    assert match.segment.source == "static" and match.segment.mac == A


def test_scan_ending_exactly_at_the_last_lease_end_is_ambiguous() -> None:
    index = LeaseIndex(
        [LeaseRecord(IP, A, t("2026-11-10T09:00:00Z"), t("2026-11-10T21:00:00Z"), "dhcp")]
    )
    assert index.match(IP, t("2026-11-10T20:50:00Z"), t("2026-11-10T21:00:00Z")).kind == "ambiguous"
    assert index.match(IP, t("2026-11-10T20:50:00Z"), t("2026-11-10T20:59:59Z")).kind == "covered"


def test_current_holders_ignore_records_starting_after_the_cutoff() -> None:
    import pandas as pd

    from provenclean.dataio import Dataset
    from provenclean.leases import current_holders

    leases = pd.DataFrame(
        [
            {
                "mac": A,
                "ip": IP,
                "start": t("2026-11-10T09:00:00Z"),
                "end": t("2026-11-10T21:00:00Z"),
            },
            {
                "mac": B,
                "ip": IP,
                "start": t("2026-11-10T21:00:00Z"),
                "end": t("2026-11-11T09:00:00Z"),
            },
        ]
    )
    empty = pd.DataFrame(columns=["ip", "mac", "start", "end"])
    data = Dataset(cmdb=empty, leases=leases, static=empty, scans=empty, edr=empty)
    assert current_holders(data) == {IP: B}
    assert current_holders(data, t("2026-11-10T21:00:00Z")) == {IP: A}
