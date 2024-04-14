"""Glue between the loaded data and the five commands' result dictionaries."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from .attribute import AssetLookup, Attribution, attribute_scans
from .compare import compute_compare
from .coverage import compute_coverage
from .dataio import Dataset, load_dataset
from .leases import LeaseIndex, build_index
from .report import with_iso_times
from .shadow import find_shadow_devices
from .timeutil import Window


@dataclass
class Analysis:
    data: Dataset
    index: LeaseIndex
    assets: AssetLookup
    attribution: Attribution

    @classmethod
    def load(cls, directory: str | Path) -> Analysis:
        data = load_dataset(directory)
        index = build_index(data)
        assets = AssetLookup(data.cmdb)
        return cls(data, index, assets, attribute_scans(data, index, assets))

    def attribution_result(self) -> dict[str, Any]:
        return {
            "summary": self.attribution.counts(),
            "scans": with_iso_times(self.attribution.rows),
            "warnings": self.attribution.warnings,
        }

    def coverage_result(self, as_of: date, window_days: int) -> dict[str, Any]:
        window = Window.from_as_of(as_of, window_days)
        return compute_coverage(self.data, self.attribution, self.assets, window)

    def shadow_result(self, as_of: date, window_days: int) -> dict[str, Any]:
        window = Window.from_as_of(as_of, window_days)
        devices = find_shadow_devices(self.data, self.attribution, self.assets, window)
        return {
            "as_of": as_of.isoformat(),
            "window_days": window_days,
            "devices": devices,
            "warnings": self.attribution.warnings,
        }

    def compare_result(self, as_of: date, window_days: int) -> dict[str, Any]:
        window = Window.from_as_of(as_of, window_days)
        coverage = compute_coverage(self.data, self.attribution, self.assets, window)
        return compute_compare(self.data, self.attribution, self.assets, coverage, window)
