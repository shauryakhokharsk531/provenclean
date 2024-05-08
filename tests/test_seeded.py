"""The seeded campus: every figure is checked against truth.json written by the generator."""

from __future__ import annotations

from datetime import date

from provenclean.analysis import Analysis
from provenclean.timeutil import parse_timestamp

AS_OF = date(2026, 11, 20)
KEYS = (
    "assets",
    "authenticated",
    "unauthenticated_only",
    "unscanned",
    "verified_clean",
    "unknown",
    "shadow",
    "stale_cmdb",
    "retired",
)


def test_input_sizes(analysis: Analysis, truth: dict) -> None:
    assert len(analysis.data.cmdb) == 1200
    assert set(analysis.data.cmdb["department"]) == {
        "Administration",
        "Computer Labs",
        "Engineering",
        "Library",
    }
    cmdb = analysis.data.cmdb
    stale = set(truth["planted"]["stale_asset_ids"])
    hosts = cmdb[
        (cmdb["department"] != "Computer Labs")
        & (cmdb["status"] == "active")
        & ~cmdb["asset_id"].isin(stale)
    ]
    # EDR is put on 70% of the active, non-lab hosts (stale entries and retired ones aside).
    share = hosts["mac"].isin(set(analysis.data.edr["mac"])).mean()
    assert abs(share - 0.7) < 0.04


def test_every_non_ambiguous_scan_matches_the_truth_mac(analysis: Analysis, truth: dict) -> None:
    rows = analysis.attribution.rows
    assert len(rows) == len(truth["scans"])
    wrong = [
        r["scan_id"]
        for r in rows
        if r["status"] != "ambiguous" and r["mac"] != truth["scans"][r["scan_id"]]["mac"]
    ]
    assert wrong == []
    attributed = [r for r in rows if r["status"] in ("attributed", "mac-conflict")]
    assert len(attributed) == len(rows) - 6


def test_six_straddling_scans_are_ambiguous_and_not_attributed(
    analysis: Analysis, truth: dict
) -> None:
    ambiguous = sorted(
        r["scan_id"] for r in analysis.attribution.rows if r["status"] == "ambiguous"
    )
    assert ambiguous == truth["planted"]["straddle_scan_ids"]
    assert len(ambiguous) == 6
    assert all(r["mac"] == "" for r in analysis.attribution.rows if r["status"] == "ambiguous")
    assert analysis.attribution.counts()["unattributed"] == 0


def test_three_scanner_mac_conflicts_are_found(analysis: Analysis, truth: dict) -> None:
    conflicts = sorted(
        r["scan_id"] for r in analysis.attribution.rows if r["status"] == "mac-conflict"
    )
    assert conflicts == truth["planted"]["conflict_scan_ids"]
    assert len(conflicts) == 3
    for row in analysis.attribution.rows:
        if row["status"] == "mac-conflict":
            assert row["mac"] != row["lease_mac"]


def test_coverage_equals_truth_for_every_department(analysis: Analysis, truth: dict) -> None:
    cover = analysis.coverage_result(AS_OF, 30)
    got = {d["department"]: d for d in cover["departments"]}
    assert set(got) == set(truth["coverage"])
    for name, expected in truth["coverage"].items():
        for key in KEYS:
            assert got[name][key] == expected[key], (name, key)
        assert got[name]["authenticated_pct"] == expected["authenticated_pct"]


def test_expired_credential_subnet_is_never_verified_clean(analysis: Analysis, truth: dict) -> None:
    ids = set(truth["planted"]["expired_credential_asset_ids"])
    assert len(ids) == 100
    cover = analysis.coverage_result(AS_OF, 30)
    rows = [d for d in cover["assets"] if d["asset_id"] in ids]
    assert len(rows) == 100
    scanned = [d for d in rows if d["state"] != "unscanned"]
    assert scanned and all(d["state"] == "unauthenticated-only" for d in scanned)
    assert not any(d["clean"] == "verified-clean" for d in rows)
    assert all(d["clean"] in ("unknown", "") for d in rows)


def test_stale_entries_are_flagged_and_left_out_of_the_denominator(
    analysis: Analysis, truth: dict
) -> None:
    cover = analysis.coverage_result(AS_OF, 30)
    stale = sorted(d["asset_id"] for d in cover["assets"] if d["state"] == "stale-cmdb")
    assert stale == truth["planted"]["stale_asset_ids"]
    assert len(stale) == 40
    counted = sum(d["assets"] for d in cover["departments"])
    assert counted == cover["total"]["assets"]
    assert counted == sum(1 for d in cover["assets"] if d["state"] not in ("stale-cmdb", "retired"))


def test_shadow_devices_are_listed_and_counted(analysis: Analysis, truth: dict) -> None:
    result = analysis.shadow_result(AS_OF, 30)
    assert sorted(d["mac"] for d in result["devices"]) == truth["planted"]["shadow_macs"]
    assert len(result["devices"]) == 25
    for device in result["devices"]:
        expected = truth["shadow"][device["mac"]]
        assert device["ips"] == expected["ips"]
        assert device["department"] == expected["department"]
        assert device["first_seen"] <= device["last_seen"]
    cover = analysis.coverage_result(AS_OF, 30)
    assert cover["total"]["shadow"] == 25


def test_naive_join_misattributes_exactly_the_truth_count(analysis: Analysis, truth: dict) -> None:
    result = analysis.compare_result(AS_OF, 30)
    assert result["findings"] == truth["compare"]["findings"]
    assert result["findings"]["misattributed_findings"] > 10000
    assert (
        result["findings"]["moved_to_other_asset"] + result["findings"]["dropped_from_naive_report"]
        == result["findings"]["misattributed_findings"]
    )


def test_lab_naive_clean_exceeds_verified_clean_by_the_truth_difference(
    analysis: Analysis, truth: dict
) -> None:
    result = analysis.compare_result(AS_OF, 30)
    got = {d["department"]: d for d in result["departments"]}
    for name, expected in truth["compare"]["departments"].items():
        for key, value in expected.items():
            assert got[name][key] == value, (name, key)
    labs = got["Computer Labs"]
    assert labs["naive_clean_pct"] > labs["verified_clean_pct"]
    assert (
        labs["naive_minus_verified_clean_pts"]
        == truth["compare"]["departments"]["Computer Labs"]["naive_minus_verified_clean_pts"]
    )
    assert labs["naive_scanned_pct"] == 100.0
    assert labs["authenticated_pct"] < 75


def test_overlapping_lease_records_warn_and_resolve_to_the_later_lease(
    analysis: Analysis, truth: dict
) -> None:
    planted = truth["planted"]["overlapping_leases"]
    warnings = analysis.attribution.warnings
    assert len(warnings) == 2
    for overlap in planted:
        assert any(overlap["ip"] in w and "the later start wins" in w for w in warnings)
        when = parse_timestamp(overlap["at"])
        holder = analysis.index.holder_at(overlap["ip"], when + 3600)
        before = analysis.index.holder_at(overlap["ip"], when - 3600)
        assert holder is not None and before is not None and holder.mac != before.mac
