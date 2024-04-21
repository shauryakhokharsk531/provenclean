"""Per-asset coverage state and per-department coverage figures."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .attribute import ATTRIBUTED, AssetLookup, Attribution
from .dataio import Dataset
from .shadow import find_shadow_devices
from .timeutil import Window

STATES = ("authenticated", "unauthenticated-only", "unscanned", "stale-cmdb", "retired")
IN_DENOMINATOR = ("authenticated", "unauthenticated-only", "unscanned")


def pct(part: int, whole: int) -> float:
    return round(100 * part / whole, 1) if whole else 0.0


def _macs_in(frame: Any, column: str, low: int, high: int, *, overlap: bool = False) -> set[str]:
    """MACs with a timestamp in [low, high), or with an interval overlapping it."""
    if overlap:
        mask = (frame["start"] < high) & (frame["end"] > low)
    else:
        mask = (frame[column] >= low) & (frame[column] < high)
    return set(frame.loc[mask, "mac"])


def _scan_stats(attribution: Attribution, window: Window) -> dict[str, dict[str, int]]:
    stats: dict[str, dict[str, int]] = {}
    for row in attribution.rows:
        if row["status"] not in ATTRIBUTED or not (window.start <= row["scan_start"] < window.end):
            continue
        entry = stats.setdefault(row["mac"], {"scans": 0, "successes": 0, "findings": 0})
        entry["scans"] += 1
        entry["successes"] += row["auth_status"] == "success"
        entry["findings"] += row["findings"]
    return stats


def _scan_macs_since(attribution: Attribution, low: int, high: int) -> set[str]:
    return {
        row["mac"]
        for row in attribution.rows
        if row["status"] in ATTRIBUTED and low <= row["scan_start"] < high
    }


def device_state(*, retired: bool, stats: dict[str, int] | None, seen_in_lookback: bool) -> str:
    """The one coverage state of a device (see the README for the precedence).

    `seen_in_lookback` is a sighting (DHCP, EDR or an attributed scan) anywhere in the 90 days
    before the window end, which includes the window itself. A device seen only before the window
    is still `unscanned`, not `stale-cmdb`. Static assignments are configuration, not sightings.
    """
    if retired:
        return "retired"
    if stats and stats["successes"] > 0:
        return "authenticated"
    if stats:
        return "unauthenticated-only"
    if seen_in_lookback:
        return "unscanned"
    return "stale-cmdb"


def clean_class(state: str, findings: int) -> str:
    """`verified-clean` needs an authenticated scan; zero findings otherwise means `unknown`."""
    if findings:
        return ""
    return "verified-clean" if state == "authenticated" else "unknown"


def compute_coverage(
    data: Dataset, attribution: Attribution, assets: AssetLookup, window: Window
) -> dict[str, Any]:
    stats = _scan_stats(attribution, window)
    dhcp = data.leases
    seen_lookback = (
        _macs_in(dhcp, "", window.lookback_start, window.end, overlap=True)
        | _macs_in(data.edr, "last_seen", window.lookback_start, window.end)
        | _scan_macs_since(attribution, window.lookback_start, window.end)
    )

    devices: list[dict[str, Any]] = []
    for asset in data.cmdb.itertuples(index=False):
        # A MAC listed twice is judged once, under the record the lookup prefers.
        owner = assets.get(asset.mac) if asset.mac else None
        own_stats = (
            stats.get(asset.mac) if owner is not None and owner.asset_id == asset.asset_id else None
        )
        mac = asset.mac
        state = device_state(
            retired=asset.status == "retired",
            stats=own_stats,
            seen_in_lookback=mac in seen_lookback,
        )
        devices.append(
            {
                "asset_id": asset.asset_id,
                "mac": mac,
                "department": asset.department or "(none)",
                "kind": "asset",
                "state": state,
                "scans": own_stats["scans"] if own_stats else 0,
                "findings": own_stats["findings"] if own_stats else 0,
            }
        )
    shadows = find_shadow_devices(data, attribution, assets, window)
    for shadow in shadows:
        own_stats = stats.get(shadow["mac"])
        state = device_state(retired=False, stats=own_stats, seen_in_lookback=True)
        devices.append(
            {
                "asset_id": "",
                "mac": shadow["mac"],
                "department": shadow["department"],
                "kind": "shadow",
                "state": state,
                "scans": own_stats["scans"] if own_stats else 0,
                "findings": own_stats["findings"] if own_stats else 0,
            }
        )
    for device in devices:
        counted = device["state"] in IN_DENOMINATOR
        device["clean"] = clean_class(device["state"], device["findings"]) if counted else ""
    devices.sort(key=lambda d: (d["kind"] != "asset", d["asset_id"], d["mac"]))

    table: dict[str, dict[str, int]] = defaultdict(
        lambda: {
            "assets": 0,
            "authenticated": 0,
            "unauthenticated_only": 0,
            "unscanned": 0,
            "verified_clean": 0,
            "unknown": 0,
            "shadow": 0,
            "stale_cmdb": 0,
            "retired": 0,
        }
    )
    for device in devices:
        row = table[device["department"]]
        state = device["state"]
        if state == "retired":
            row["retired"] += 1
        elif state == "stale-cmdb":
            row["stale_cmdb"] += 1
        else:
            row["assets"] += 1
            row[state.replace("-", "_")] += 1
            row["shadow"] += device["kind"] == "shadow"
            if device["clean"] == "verified-clean":
                row["verified_clean"] += 1
            elif device["clean"] == "unknown":
                row["unknown"] += 1
    departments = []
    for name in sorted(table):
        row = dict(table[name])
        departments.append(
            {
                "department": name,
                **row,
                "authenticated_pct": pct(row["authenticated"], row["assets"]),
            }
        )
    total: dict[str, Any] = {"department": "Total"}
    for key in departments[0] if departments else []:
        if key not in ("department", "authenticated_pct"):
            total[key] = sum(d[key] for d in departments)
    if departments:
        total["authenticated_pct"] = pct(total["authenticated"], total["assets"])
    return {
        "as_of": window.as_of.isoformat(),
        "window_days": window.days,
        "departments": departments,
        "total": total,
        "assets": devices,
        "warnings": attribution.warnings,
    }
