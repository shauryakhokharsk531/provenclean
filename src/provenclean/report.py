"""Markdown and JSON rendering. Output depends only on the result dictionaries."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from .attribute import STATUSES
from .timeutil import iso

MAX_IPS = 4


def to_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2) + "\n"


def _table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> list[str]:
    align = []
    for position in range(len(headers)):
        column = [row[position] for row in rows]
        numeric = bool(column) and all(
            isinstance(v, int | float) and not isinstance(v, bool) for v in column
        )
        align.append("---:" if numeric else "---")
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join(align) + " |"]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return lines


def _warnings(warnings: list[str]) -> list[str]:
    if not warnings:
        return []
    return ["", f"Data-quality warnings ({len(warnings)}):", ""] + [f"- {w}" for w in warnings]


def _percent(value: float) -> str:
    return f"{value:.1f}%"


def attribution_md(result: dict[str, Any]) -> str:
    lines = ["# Scan attribution", ""]
    lines += _table(
        ["Status", "Scans"], [[status, result["summary"][status]] for status in STATUSES]
    )
    flagged = [r for r in result["scans"] if r["status"] != "attributed"]
    lines += ["", f"Scans set aside or flagged ({len(flagged)}):", ""]
    rows = [
        [
            r["scan_id"],
            r["target_ip"],
            r["scan_start"],
            r["status"],
            r["mac"] or "-",
            r["lease_mac"] or "-",
        ]
        for r in flagged
    ]
    lines += _table(["Scan", "Target IP", "Start", "Status", "MAC used", "Lease MAC"], rows)
    lines += _warnings(result["warnings"])
    return "\n".join(lines) + "\n"


def coverage_md(result: dict[str, Any]) -> str:
    lines = [f"# Coverage as of {result['as_of']} ({result['window_days']}-day window)", ""]
    headers = [
        "Department",
        "Assets",
        "Authenticated",
        "Unauth-only",
        "Unscanned",
        "Verified clean",
        "Unknown",
        "Shadow",
        "Stale CMDB",
        "Retired",
        "Authenticated %",
    ]
    rows = []
    for d in [*result["departments"], result["total"]]:
        rows.append(
            [
                d["department"],
                d["assets"],
                d["authenticated"],
                d["unauthenticated_only"],
                d["unscanned"],
                d["verified_clean"],
                d["unknown"],
                d["shadow"],
                d["stale_cmdb"],
                d["retired"],
                _percent(d["authenticated_pct"]),
            ]
        )
    lines += _table(headers, rows)
    lines += [
        "",
        "Assets = active, non-stale CMDB assets plus shadow devices. Stale CMDB and retired "
        "records are excluded. Verified clean = authenticated with zero findings; unknown = "
        "zero findings without an authenticated scan.",
    ]
    lines += _warnings(result["warnings"])
    return "\n".join(lines) + "\n"


def shadow_md(result: dict[str, Any]) -> str:
    lines = [
        f"# Shadow devices as of {result['as_of']} ({result['window_days']}-day window)",
        "",
        f"{len(result['devices'])} devices seen with no CMDB record.",
        "",
    ]
    rows = []
    for d in result["devices"]:
        ips = d["ips"]
        shown = ", ".join(ips[:MAX_IPS]) + (
            f" (+{len(ips) - MAX_IPS} more)" if len(ips) > MAX_IPS else ""
        )
        rows.append(
            [
                d["mac"],
                d["department"],
                d["first_seen"],
                d["last_seen"],
                shown,
                "+".join(d["sources"]),
            ]
        )
    lines += _table(["MAC", "Department", "First seen", "Last seen", "IPs held", "Seen in"], rows)
    lines += _warnings(result["warnings"])
    return "\n".join(lines) + "\n"


def compare_md(result: dict[str, Any]) -> str:
    f = result["findings"]
    lines = [
        f"# Naive join vs attribution, as of {result['as_of']} "
        f"({result['window_days']}-day window)",
        "",
        "Findings in the window:",
        "",
    ]
    lines += _table(
        ["Measure", "Findings"],
        [
            ["All scans in window", f["findings"]],
            ["Attributed to a device", f["attributed_findings"]],
            ["Naive join put on a different device", f["misattributed_findings"]],
            ["  of which on another CMDB asset", f["moved_to_other_asset"]],
            ["  of which on no CMDB asset (dropped)", f["dropped_from_naive_report"]],
            ["Set aside (ambiguous or unattributed)", f["set_aside_findings"]],
            ["  of which the naive join credits to an asset", f["set_aside_credited_by_naive"]],
        ],
    )
    lines += ["", "Coverage and clean figures per department:", ""]
    rows = [
        [
            d["department"],
            _percent(d["naive_scanned_same_denominator_pct"]),
            _percent(d["authenticated_pct"]),
            _percent(d["naive_clean_pct"]),
            _percent(d["naive_clean_same_denominator_pct"]),
            _percent(d["verified_clean_pct"]),
            f"{d['naive_minus_verified_clean_pts']:+.1f}",
        ]
        for d in result["departments"]
    ]
    lines += _table(
        [
            "Department",
            "Naive scanned",
            "Authenticated",
            "Naive clean (as reported)",
            "Naive clean (same denominator)",
            "Verified clean",
            "Naive minus verified clean, same denominator (pts)",
        ],
        rows,
    )
    lines += [
        "",
        "Naive scanned and the same-denominator clean figure divide by the verified "
        "denominator (active, non-stale assets plus shadow devices); "
        '"as reported" divides by every active CMDB asset, stale ones included.',
    ]
    lines += _warnings(result["warnings"])
    return "\n".join(lines) + "\n"


def with_iso_times(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for row in rows:
        shown = dict(row)
        shown["scan_start"] = iso(row["scan_start"])
        shown["scan_end"] = iso(row["scan_end"])
        out.append(shown)
    return out
