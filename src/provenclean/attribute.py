"""Attribute each scan to the device that held the target address while the scan ran."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pandas as pd

from .dataio import Dataset
from .leases import LeaseIndex

ATTRIBUTED = ("attributed", "mac-conflict")
STATUSES = ("attributed", "mac-conflict", "ambiguous", "unattributed")


class AssetLookup:
    """MAC -> CMDB asset. A MAC listed twice resolves to the active record, then the lowest id."""

    def __init__(self, cmdb: pd.DataFrame) -> None:
        rows = sorted(
            cmdb.itertuples(index=False), key=lambda r: (r.status != "active", r.asset_id)
        )
        self.by_mac: dict[str, Any] = {}
        self.warnings: list[str] = []
        for row in rows:
            if not row.mac:
                continue
            if row.mac in self.by_mac:
                kept = self.by_mac[row.mac].asset_id
                self.warnings.append(
                    f"duplicate CMDB MAC {row.mac}: {row.asset_id} ignored in favour of {kept}"
                )
            else:
                self.by_mac[row.mac] = row
        self.warnings.sort()

    def get(self, mac: str) -> Any | None:
        return self.by_mac.get(mac)


@dataclass
class Attribution:
    rows: list[dict[str, Any]]
    warnings: list[str]

    def counts(self) -> dict[str, int]:
        tally = dict.fromkeys(STATUSES, 0)
        for row in self.rows:
            tally[row["status"]] += 1
        return tally


def attribute_scans(data: Dataset, index: LeaseIndex, assets: AssetLookup) -> Attribution:
    rows: list[dict[str, Any]] = []
    for scan in data.scans.itertuples(index=False):
        match = index.match(scan.target_ip, scan.scan_start, scan.scan_end)
        lease_mac = match.segment.mac if match.kind == "covered" and match.segment else ""
        basis = "none"
        mac = ""
        if scan.observed_mac:
            mac = scan.observed_mac
            if not lease_mac:
                status, basis = "attributed", "scanner-mac"
            elif lease_mac == mac:
                status = "attributed"
                basis = "static" if match.segment and match.segment.source == "static" else "lease"
            else:
                status, basis = "mac-conflict", "scanner-mac"
        elif match.kind == "covered" and match.segment:
            mac = lease_mac
            status = "attributed"
            basis = "static" if match.segment.source == "static" else "lease"
        elif match.kind == "ambiguous":
            status = "ambiguous"
        else:
            status = "unattributed"

        asset = assets.get(mac) if mac else None
        if not mac:
            device = ""
        elif asset is not None:
            device = "asset"
        else:
            device = "shadow"
        rows.append(
            {
                "scan_id": scan.scan_id,
                "target_ip": scan.target_ip,
                "scan_start": scan.scan_start,
                "scan_end": scan.scan_end,
                "status": status,
                "basis": basis,
                "mac": mac,
                "lease_mac": lease_mac,
                "device": device,
                "asset_id": asset.asset_id if asset is not None else "",
                "auth_status": scan.auth_status,
                "critical": int(scan.critical),
                "findings": int(scan.findings),
            }
        )
    return Attribution(rows=rows, warnings=sorted(index.warnings + assets.warnings))
