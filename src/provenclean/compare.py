"""The naive current-IP join next to the attributed result."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .attribute import ATTRIBUTED, AssetLookup, Attribution
from .coverage import IN_DENOMINATOR, pct
from .dataio import Dataset
from .leases import current_holders
from .timeutil import Window


def compute_compare(
    data: Dataset,
    attribution: Attribution,
    assets: AssetLookup,
    coverage: dict[str, Any],
    window: Window,
) -> dict[str, Any]:
    holders = current_holders(data, window.end)
    totals = {
        "scans": 0,
        "findings": 0,
        "attributed_findings": 0,
        "misattributed_findings": 0,
        "moved_to_other_asset": 0,
        "dropped_from_naive_report": 0,
        "set_aside_findings": 0,
        "set_aside_credited_by_naive": 0,
    }
    naive_scans: dict[str, int] = defaultdict(int)
    naive_findings: dict[str, int] = defaultdict(int)
    for row in attribution.rows:
        if not (window.start <= row["scan_start"] < window.end):
            continue
        findings = row["findings"]
        naive_mac = holders.get(row["target_ip"], "")
        naive_asset = assets.get(naive_mac) if naive_mac else None
        totals["scans"] += 1
        totals["findings"] += findings
        if naive_asset is not None:
            naive_scans[naive_asset.asset_id] += 1
            naive_findings[naive_asset.asset_id] += findings
        if row["status"] in ATTRIBUTED:
            totals["attributed_findings"] += findings
            if naive_mac != row["mac"]:
                totals["misattributed_findings"] += findings
                if naive_asset is not None:
                    totals["moved_to_other_asset"] += findings
                else:
                    totals["dropped_from_naive_report"] += findings
        else:
            totals["set_aside_findings"] += findings
            if naive_asset is not None:
                totals["set_aside_credited_by_naive"] += findings

    # Assets the verified view counts (active and not stale); the naive join cannot see shadows.
    counted_assets = {
        d["asset_id"]
        for d in coverage["assets"]
        if d["kind"] == "asset" and d["state"] in IN_DENOMINATOR
    }
    naive: dict[str, dict[str, int]] = defaultdict(
        lambda: {"denominator": 0, "scanned": 0, "clean": 0, "same_scanned": 0, "same_clean": 0}
    )
    for asset in data.cmdb.itertuples(index=False):
        if asset.status != "active":
            continue
        row = naive[asset.department or "(none)"]
        row["denominator"] += 1
        if naive_scans.get(asset.asset_id):
            row["scanned"] += 1
            clean = naive_findings[asset.asset_id] == 0
            row["clean"] += clean
            if asset.asset_id in counted_assets:
                row["same_scanned"] += 1
                row["same_clean"] += clean

    departments = []
    for entry in coverage["departments"]:
        name = entry["department"]
        base = naive.get(name, naive.default_factory())  # type: ignore[misc]
        naive_scanned_pct = pct(base["scanned"], base["denominator"])
        naive_clean_pct = pct(base["clean"], base["denominator"])
        # Like for like: the naive counts over the verified denominator.
        same_scanned_pct = pct(base["same_scanned"], entry["assets"])
        same_clean_pct = pct(base["same_clean"], entry["assets"])
        departments.append(
            {
                "department": name,
                "naive_denominator": base["denominator"],
                "naive_scanned": base["scanned"],
                "naive_clean": base["clean"],
                "denominator": entry["assets"],
                "authenticated": entry["authenticated"],
                "verified_clean": entry["verified_clean"],
                "unknown": entry["unknown"],
                "naive_scanned_pct": naive_scanned_pct,
                "authenticated_pct": entry["authenticated_pct"],
                "naive_clean_pct": naive_clean_pct,
                "verified_clean_pct": pct(entry["verified_clean"], entry["assets"]),
                "naive_scanned_same_denominator_pct": same_scanned_pct,
                "naive_clean_same_denominator_pct": same_clean_pct,
                "coverage_change_pct": round(entry["authenticated_pct"] - same_scanned_pct, 1),
                "naive_minus_verified_clean_pts": round(
                    same_clean_pct - pct(entry["verified_clean"], entry["assets"]), 1
                ),
            }
        )
    return {
        "as_of": window.as_of.isoformat(),
        "window_days": window.days,
        "findings": totals,
        "departments": departments,
        "warnings": attribution.warnings,
    }
