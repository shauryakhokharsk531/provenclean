"""Devices seen on the network in the window that the CMDB does not know."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .attribute import ATTRIBUTED, AssetLookup, Attribution
from .dataio import Dataset
from .normalize import ip_key, subnet24
from .timeutil import Window, iso

UNASSIGNED = "(unassigned)"


def subnet_departments(data: Dataset, assets: AssetLookup) -> dict[str, str]:
    """The department owning most distinct CMDB assets that held a lease in each /24."""
    members: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for lease in data.leases.itertuples(index=False):
        asset = assets.get(lease.mac)
        if asset is not None and asset.department:
            members[subnet24(lease.ip)][asset.department].add(asset.asset_id)
    result: dict[str, str] = {}
    for subnet, departments in members.items():
        ranked = sorted(departments.items(), key=lambda item: (-len(item[1]), item[0]))
        result[subnet] = ranked[0][0]
    return result


def find_shadow_devices(
    data: Dataset, attribution: Attribution, assets: AssetLookup, window: Window
) -> list[dict[str, Any]]:
    """DHCP, EDR or attributed-scan sightings in the window of a MAC with no CMDB record."""
    sources: dict[str, set[str]] = defaultdict(set)

    def note(mac: str, source: str) -> None:
        if mac and assets.get(mac) is None:
            sources[mac].add(source)

    leases = data.leases
    in_window = leases[(leases["start"] < window.end) & (leases["end"] > window.start)]
    for mac in in_window["mac"].unique():
        note(mac, "dhcp")
    edr = data.edr[(data.edr["last_seen"] >= window.start) & (data.edr["last_seen"] < window.end)]
    for mac in edr["mac"].unique():
        note(mac, "edr")
    scan_times: dict[str, list[int]] = defaultdict(list)
    for row in attribution.rows:
        if (
            row["status"] in ATTRIBUTED
            and window.start <= row["scan_start"] < window.end
            and assets.get(row["mac"]) is None
        ):
            note(row["mac"], "scan")
        if row["status"] in ATTRIBUTED and row["scan_start"] < window.end:
            scan_times[row["mac"]].append(row["scan_start"])
            scan_times[row["mac"]].append(row["scan_end"])
    if not sources:
        return []

    held: dict[str, set[str]] = defaultdict(set)
    lease_starts: dict[str, list[int]] = defaultdict(list)
    for r in leases.itertuples(index=False):
        if r.mac in sources and r.start < window.end:
            lease_starts[r.mac].append(r.start)
            if r.end > window.start:
                held[r.mac].add(r.ip)
    for r in data.static.itertuples(index=False):
        if r.mac in sources and r.start < window.end and r.end > window.start:
            held[r.mac].add(r.ip)
    edr_seen: dict[str, list[int]] = defaultdict(list)
    edr_host: dict[str, str] = {}
    for r in data.edr.itertuples(index=False):
        if r.mac in sources and r.last_seen < window.end:
            edr_seen[r.mac].append(r.last_seen)
            edr_host[r.mac] = r.hostname

    dominant = subnet_departments(data, assets)
    devices: list[dict[str, Any]] = []
    for mac in sorted(sources):
        votes: dict[str, int] = defaultdict(int)
        for r in in_window[in_window["mac"] == mac].itertuples(index=False):
            department = dominant.get(subnet24(r.ip))
            if department:
                votes[department] += 1
        department = (
            sorted(votes.items(), key=lambda item: (-item[1], item[0]))[0][0]
            if votes
            else UNASSIGNED
        )
        seen = lease_starts[mac] + edr_seen[mac] + scan_times[mac]
        devices.append(
            {
                "mac": mac,
                "department": department,
                "first_seen": iso(min(seen)) if seen else "",
                "last_seen": iso(max(seen)) if seen else "",
                "ips": sorted(held[mac], key=ip_key),
                "sources": sorted(sources[mac]),
                "edr_hostname": edr_host.get(mac, ""),
            }
        )
    devices.sort(key=lambda d: (d["department"], d["mac"]))
    return devices
