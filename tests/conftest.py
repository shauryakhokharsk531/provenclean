"""Shared fixtures: the seeded campus is generated once per session."""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path

import pytest

from provenclean.analysis import Analysis
from provenclean.generate import generate_dataset

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def squash(text: str) -> str:
    """Strip ANSI codes and collapse whitespace before asserting on CLI output."""
    return " ".join(ANSI.sub("", text).split())


@pytest.fixture(scope="session")
def campus_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("campus")
    generate_dataset(3, out)
    return out


@pytest.fixture(scope="session")
def truth(campus_dir: Path) -> dict:
    return json.loads((campus_dir / "truth.json").read_text())


@pytest.fixture(scope="session")
def analysis(campus_dir: Path) -> Analysis:
    return Analysis.load(campus_dir)


def write_inputs(
    directory: Path,
    *,
    cmdb: list[list[str]] | None = None,
    leases: list[list[str]] | None = None,
    static: list[list[str]] | None = None,
    scans: list[list[str]] | None = None,
    edr: list[list[str]] | None = None,
) -> Path:
    """Write a small hand-made input set; rows are lists matching each file's columns."""
    tables = {
        "cmdb.csv": (
            ["asset_id", "hostname", "mac", "department", "status", "retired_date"],
            cmdb,
        ),
        "dhcp_leases.csv": (["mac", "ip", "lease_start", "lease_end"], leases),
        "static_assignments.csv": (["ip", "mac", "assigned_from", "assigned_to"], static),
        "scans.csv": (
            [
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
            scans,
        ),
        "edr_agents.csv": (["agent_id", "hostname", "mac", "last_seen"], edr),
    }
    directory.mkdir(parents=True, exist_ok=True)
    for name, (header, rows) in tables.items():
        with (directory / name).open("w", newline="") as handle:
            writer = csv.writer(handle, lineterminator="\n")
            writer.writerow(header)
            writer.writerows(rows or [])
    return directory
