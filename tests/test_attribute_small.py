"""Attribution, coverage states and error handling on small hand-made inputs."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from provenclean.analysis import Analysis
from provenclean.coverage import clean_class, device_state
from provenclean.dataio import DataError, load_dataset

from .conftest import write_inputs

A, B, C = "aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb", "cc:cc:cc:cc:cc:cc"
CMDB = [
    ["A1", "host-a", A, "Labs", "active", ""],
    ["A2", "host-b", B, "Labs", "active", ""],
    ["A3", "host-old", "dd:dd:dd:dd:dd:dd", "Labs", "retired", "2026-01-01"],
]
LEASES = [
    ["AA-AA-AA-AA-AA-AA", "10.1.1.5", "2026-11-10T09:00:00Z", "2026-11-10T21:00:00Z"],
    ["BB-BB-BB-BB-BB-BB", "10.1.1.5", "2026-11-10T21:00:00Z", "2026-11-11T09:00:00Z"],
]


def scan(sid: str, start: str, end: str, observed: str = "", auth: str = "success", crit: int = 0):
    return [sid, "10.1.1.5", start, end, observed, "host", auth, str(crit), "0", "0", "0"]


def run(tmp_path: Path, scans: list[list[str]], **extra) -> Analysis:
    write_inputs(tmp_path, cmdb=CMDB, leases=LEASES, scans=scans, **extra)
    return Analysis.load(tmp_path)


def by_id(analysis: Analysis) -> dict[str, dict]:
    return {row["scan_id"]: row for row in analysis.attribution.rows}


def test_lease_boundaries_decide_the_asset(tmp_path: Path) -> None:
    rows = by_id(
        run(
            tmp_path,
            [
                scan("s1", "2026-11-10T20:00:00Z", "2026-11-10T20:10:00Z"),
                scan("s2", "2026-11-10T21:05:00Z", "2026-11-10T21:20:00Z"),
                scan("s3", "2026-11-10T20:55:00Z", "2026-11-10T21:10:00Z"),
                scan("s4", "2026-11-10T21:00:00Z", "2026-11-10T21:10:00Z"),
            ],
        )
    )
    assert (rows["s1"]["status"], rows["s1"]["asset_id"]) == ("attributed", "A1")
    assert (rows["s2"]["status"], rows["s2"]["asset_id"]) == ("attributed", "A2")
    assert (rows["s3"]["status"], rows["s3"]["mac"]) == ("ambiguous", "")
    assert (rows["s4"]["status"], rows["s4"]["asset_id"]) == ("attributed", "A2")


def test_scanner_observed_mac_wins_and_is_flagged(tmp_path: Path) -> None:
    rows = by_id(run(tmp_path, [scan("s1", "2026-11-10T20:00:00Z", "2026-11-10T20:10:00Z", B)]))
    row = rows["s1"]
    assert (row["status"], row["mac"], row["lease_mac"], row["asset_id"]) == (
        "mac-conflict",
        B,
        A,
        "A2",
    )


def test_matching_observed_mac_is_a_plain_attribution(tmp_path: Path) -> None:
    rows = by_id(run(tmp_path, [scan("s1", "2026-11-10T20:00:00Z", "2026-11-10T20:10:00Z", A)]))
    assert rows["s1"]["status"] == "attributed"


def test_no_lease_gives_unattributed_but_an_observed_mac_still_attributes(tmp_path: Path) -> None:
    rows = by_id(
        run(
            tmp_path,
            [
                scan("s1", "2026-11-12T10:00:00Z", "2026-11-12T10:05:00Z"),
                scan("s2", "2026-11-12T10:00:00Z", "2026-11-12T10:05:00Z", C),
            ],
        )
    )
    assert rows["s1"]["status"] == "unattributed"
    assert (rows["s2"]["status"], rows["s2"]["device"]) == ("attributed", "shadow")


def test_unknown_mac_is_a_shadow_device(tmp_path: Path) -> None:
    write_inputs(
        tmp_path,
        cmdb=CMDB,
        leases=[["cc:cc:cc:cc:cc:cc", "10.1.1.9", "2026-11-19T00:00:00Z", "2026-11-20T00:00:00Z"]],
        scans=[
            [
                "s1",
                "10.1.1.9",
                "2026-11-19T10:00:00Z",
                "2026-11-19T10:05:00Z",
                "",
                "x",
                "failed",
                "0",
                "0",
                "0",
                "0",
            ]
        ],
    )
    result = Analysis.load(tmp_path)
    row = result.attribution.rows[0]
    assert (row["device"], row["asset_id"], row["mac"]) == ("shadow", "", C)
    devices = result.shadow_result(date(2026, 11, 20), 30)["devices"]
    assert [d["mac"] for d in devices] == [C]
    assert devices[0]["ips"] == ["10.1.1.9"]


def test_static_assignment_attributes_scans(tmp_path: Path) -> None:
    write_inputs(
        tmp_path,
        cmdb=CMDB,
        static=[["10.1.1.5", "AA:AA:AA:AA:AA:AA", "2024-03-01T00:00:00Z", ""]],
        scans=[scan("s1", "2026-11-10T20:00:00Z", "2026-11-10T20:10:00Z")],
    )
    row = Analysis.load(tmp_path).attribution.rows[0]
    assert (row["basis"], row["asset_id"]) == ("static", "A1")


def test_zero_findings_is_clean_only_when_authenticated(tmp_path: Path) -> None:
    result = run(
        tmp_path,
        [
            scan("s1", "2026-11-10T20:00:00Z", "2026-11-10T20:10:00Z", auth="success"),
            scan("s2", "2026-11-10T21:05:00Z", "2026-11-10T21:20:00Z", auth="failed"),
        ],
    )
    cover = result.coverage_result(date(2026, 11, 20), 30)
    states = {d["asset_id"]: d for d in cover["assets"]}
    assert (states["A1"]["state"], states["A1"]["clean"]) == ("authenticated", "verified-clean")
    assert (states["A2"]["state"], states["A2"]["clean"]) == ("unauthenticated-only", "unknown")
    assert states["A3"]["state"] == "retired"
    labs = cover["departments"][0]
    assert (labs["assets"], labs["verified_clean"], labs["unknown"], labs["retired"]) == (
        2,
        1,
        1,
        1,
    )


def test_scans_outside_the_window_do_not_count(tmp_path: Path) -> None:
    result = run(tmp_path, [scan("s1", "2026-11-10T20:00:00Z", "2026-11-10T20:10:00Z")])
    cover = result.coverage_result(date(2026, 11, 20), 5)
    states = {d["asset_id"]: d["state"] for d in cover["assets"]}
    assert states["A1"] == "unscanned"  # seen in DHCP in the 90-day lookback, not scanned in window


def test_device_state_precedence() -> None:
    stats = {"scans": 2, "successes": 1, "findings": 0}
    assert device_state(retired=True, stats=stats, seen_in_lookback=True) == "retired"
    assert device_state(retired=False, stats=stats, seen_in_lookback=False) == "authenticated"
    only = {"scans": 1, "successes": 0, "findings": 0}
    assert device_state(retired=False, stats=only, seen_in_lookback=False) == "unauthenticated-only"
    assert device_state(retired=False, stats=None, seen_in_lookback=True) == "unscanned"
    assert device_state(retired=False, stats=None, seen_in_lookback=False) == "stale-cmdb"
    assert clean_class("authenticated", 0) == "verified-clean"
    assert clean_class("unauthenticated-only", 0) == "unknown"
    assert clean_class("authenticated", 3) == ""


def test_stale_asset_is_excluded_from_the_denominator(tmp_path: Path) -> None:
    write_inputs(tmp_path, cmdb=[["A1", "h", A, "Labs", "active", ""]], leases=[])
    cover = Analysis.load(tmp_path).coverage_result(date(2026, 11, 20), 30)
    assert cover["assets"][0]["state"] == "stale-cmdb"
    assert cover["departments"][0]["assets"] == 0
    assert cover["departments"][0]["stale_cmdb"] == 1


def test_duplicate_cmdb_mac_warns_and_prefers_the_active_record(tmp_path: Path) -> None:
    write_inputs(
        tmp_path,
        cmdb=[
            ["A1", "h", A, "Labs", "retired", "2025-01-01"],
            ["A2", "h2", A, "Labs", "active", ""],
        ],
        leases=LEASES,
        scans=[scan("s1", "2026-11-10T20:00:00Z", "2026-11-10T20:10:00Z")],
    )
    result = Analysis.load(tmp_path)
    assert result.attribution.rows[0]["asset_id"] == "A2"
    assert any("duplicate CMDB MAC" in w for w in result.attribution.warnings)


def test_missing_file_and_bad_values_are_reported(tmp_path: Path) -> None:
    write_inputs(tmp_path, cmdb=CMDB)
    (tmp_path / "scans.csv").unlink()
    with pytest.raises(DataError, match="missing input file: scans.csv"):
        load_dataset(tmp_path)

    bad = tmp_path / "bad"
    write_inputs(bad, cmdb=[["A1", "h", "nonsense", "Labs", "active", ""]])
    with pytest.raises(DataError, match="not a MAC"):
        load_dataset(bad)

    worse = tmp_path / "worse"
    write_inputs(
        worse,
        cmdb=CMDB,
        scans=[scan("s1", "2026-11-10T20:00:00Z", "2026-11-10T20:10:00Z", auth="maybe")],
    )
    with pytest.raises(DataError, match="unknown auth_status"):
        load_dataset(worse)

    backwards = tmp_path / "backwards"
    write_inputs(
        backwards,
        cmdb=CMDB,
        leases=[[A, "10.1.1.5", "2026-11-10T21:00:00Z", "2026-11-10T09:00:00Z"]],
    )
    with pytest.raises(DataError, match="lease_end must be after"):
        load_dataset(backwards)


def test_static_assignment_alone_is_not_a_sighting(tmp_path: Path) -> None:
    write_inputs(
        tmp_path,
        cmdb=[["S1", "srv", C, "Servers", "active", ""]],
        static=[["10.9.0.5", C, "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z"]],
    )
    cover = Analysis.load(tmp_path).coverage_result(date(2026, 11, 20), 30)
    assert cover["assets"][0]["state"] == "stale-cmdb"
