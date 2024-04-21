"""Load and validate the five input CSVs. Every timestamp is UTC; every MAC is normalised."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from .normalize import normalize_mac
from .timeutil import FAR_FUTURE, parse_timestamp

FILES = {
    "cmdb": "cmdb.csv",
    "leases": "dhcp_leases.csv",
    "static": "static_assignments.csv",
    "scans": "scans.csv",
    "edr": "edr_agents.csv",
}
COLUMNS = {
    "cmdb": ["asset_id", "hostname", "mac", "department", "status", "retired_date"],
    "leases": ["mac", "ip", "lease_start", "lease_end"],
    "static": ["ip", "mac", "assigned_from", "assigned_to"],
    "scans": [
        "scan_id",
        "target_ip",
        "scan_start",
        "scan_end",
        "observed_mac",
        "reported_hostname",
        "auth_status",
        "critical",
        "high",
        "medium",
        "low",
    ],
    "edr": ["agent_id", "hostname", "mac", "last_seen"],
}
SEVERITIES = ("critical", "high", "medium", "low")
AUTH_STATUSES = ("success", "failed", "not-attempted")
ASSET_STATUSES = ("active", "retired")


class DataError(ValueError):
    """Raised when an input file is missing, malformed or inconsistent."""


@dataclass
class Dataset:
    cmdb: pd.DataFrame
    leases: pd.DataFrame
    static: pd.DataFrame
    scans: pd.DataFrame
    edr: pd.DataFrame


def _read(directory: Path, key: str) -> pd.DataFrame:
    path = directory / FILES[key]
    if not path.is_file():
        raise DataError(f"missing input file: {path.name}")
    frame = pd.read_csv(path, dtype=str, keep_default_na=False)
    missing = [c for c in COLUMNS[key] if c not in frame.columns]
    if missing:
        raise DataError(f"{path.name}: missing columns {', '.join(missing)}")
    frame = frame[COLUMNS[key]].copy()
    for column in frame.columns:
        frame[column] = frame[column].str.strip()
    return frame


def _times(frame: pd.DataFrame, column: str, name: str, blank: int | None = None) -> list[int]:
    out: list[int] = []
    for position, value in enumerate(frame[column], start=2):
        if value == "":
            if blank is None:
                raise DataError(f"{name}: row {position}: empty {column}")
            out.append(blank)
            continue
        try:
            out.append(parse_timestamp(value))
        except ValueError as exc:
            raise DataError(f"{name}: row {position}: bad {column} {value!r}") from exc
    return out


def _macs(frame: pd.DataFrame, column: str, name: str) -> list[str]:
    out: list[str] = []
    for position, value in enumerate(frame[column], start=2):
        try:
            out.append(normalize_mac(value))
        except ValueError as exc:
            raise DataError(f"{name}: row {position}: {exc}") from exc
    return out


def _ints(frame: pd.DataFrame, column: str, name: str) -> list[int]:
    out: list[int] = []
    for position, value in enumerate(frame[column], start=2):
        try:
            number = int(value) if value else 0
        except ValueError as exc:
            raise DataError(f"{name}: row {position}: bad {column} {value!r}") from exc
        if number < 0:
            raise DataError(f"{name}: row {position}: negative {column}")
        out.append(number)
    return out


def _sorted(frame: pd.DataFrame, keys: list[str]) -> pd.DataFrame:
    return frame.sort_values(keys, kind="stable").reset_index(drop=True)


def load_dataset(directory: str | Path) -> Dataset:
    """Read the five CSVs from `directory`. Row order in the files never affects the result."""
    directory = Path(directory)

    cmdb = _read(directory, "cmdb")
    cmdb["mac"] = _macs(cmdb, "mac", "cmdb.csv")
    cmdb["status"] = cmdb["status"].str.lower()
    bad = sorted(set(cmdb["status"]) - set(ASSET_STATUSES))
    if bad:
        raise DataError(f"cmdb.csv: unknown status {', '.join(bad)}")
    cmdb = _sorted(cmdb, ["asset_id"])

    leases = _read(directory, "leases")
    leases["mac"] = _macs(leases, "mac", "dhcp_leases.csv")
    leases["start"] = _times(leases, "lease_start", "dhcp_leases.csv")
    leases["end"] = _times(leases, "lease_end", "dhcp_leases.csv")
    leases = leases[["mac", "ip", "start", "end"]]
    if (leases["end"] <= leases["start"]).any():
        raise DataError("dhcp_leases.csv: lease_end must be after lease_start")
    leases = _sorted(leases, ["ip", "start", "end", "mac"])

    static = _read(directory, "static")
    static["mac"] = _macs(static, "mac", "static_assignments.csv")
    static["start"] = _times(static, "assigned_from", "static_assignments.csv")
    static["end"] = _times(static, "assigned_to", "static_assignments.csv", blank=FAR_FUTURE)
    static = static[["mac", "ip", "start", "end"]]
    if (static["end"] <= static["start"]).any():
        raise DataError("static_assignments.csv: assigned_to must be after assigned_from")
    static = _sorted(static, ["ip", "start", "end", "mac"])

    scans = _read(directory, "scans")
    scans["scan_start"] = _times(scans, "scan_start", "scans.csv")
    scans["scan_end"] = _times(scans, "scan_end", "scans.csv")
    scans["observed_mac"] = _macs(scans, "observed_mac", "scans.csv")
    scans["auth_status"] = scans["auth_status"].str.lower()
    bad = sorted(set(scans["auth_status"]) - set(AUTH_STATUSES))
    if bad:
        raise DataError(f"scans.csv: unknown auth_status {', '.join(bad)}")
    for severity in SEVERITIES:
        scans[severity] = _ints(scans, severity, "scans.csv")
    if (scans["scan_end"] < scans["scan_start"]).any():
        raise DataError("scans.csv: scan_end is before scan_start")
    scans["findings"] = scans[list(SEVERITIES)].sum(axis=1)
    scans = _sorted(scans, ["scan_start", "target_ip", "scan_id"])

    edr = _read(directory, "edr")
    edr["mac"] = _macs(edr, "mac", "edr_agents.csv")
    edr["last_seen"] = _times(edr, "last_seen", "edr_agents.csv")
    edr = _sorted(edr, ["mac", "last_seen", "agent_id"])

    return Dataset(cmdb=cmdb, leases=leases, static=static, scans=scans, edr=edr)
