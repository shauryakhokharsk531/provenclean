"""Command line interface: generate, attribute, coverage, shadow, compare."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from . import report
from .analysis import Analysis
from .dataio import DataError
from .generate import generate_dataset

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Attribute scans to the device that held the IP at scan time and measure real coverage.",
)


class Format(StrEnum):
    md = "md"
    json = "json"


DataDir = Annotated[
    Path,
    typer.Option(
        "--data", "-d", exists=True, file_okay=False, help="Directory with the input CSVs."
    ),
]
AsOf = Annotated[
    datetime,
    typer.Option("--as-of", formats=["%Y-%m-%d"], help="Analysis date (UTC), e.g. 2026-11-20."),
]
WindowDays = Annotated[int, typer.Option("--window-days", min=1, help="Window length in days.")]
OutFormat = Annotated[Format, typer.Option("--format", "-f", help="Output format.")]
OutPath = Annotated[Path | None, typer.Option("--output", "-o", help="Write here, not stdout.")]


def _emit(text: str, output: Path | None) -> None:
    if output is None:
        typer.echo(text, nl=False)
    else:
        output.write_text(text, encoding="utf-8", newline="\n")


def _load(data: Path) -> Analysis:
    try:
        return Analysis.load(data)
    except DataError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@app.command()
def generate(
    seed: Annotated[int, typer.Option(help="Seed for the synthetic campus.")] = 3,
    out: Annotated[Path, typer.Option(help="Directory to write the CSVs and truth.json.")] = Path(
        "data"
    ),
) -> None:
    """Write a synthetic campus: all five input CSVs plus truth.json."""
    summary = generate_dataset(seed, out)
    for name, count in summary.items():
        typer.echo(f"{name}: {count}")
    typer.echo(f"wrote {out}/")


@app.command()
def attribute(data: DataDir, fmt: OutFormat = Format.md, output: OutPath = None) -> None:
    """Attribute every scan to a MAC and CMDB asset."""
    result = _load(data).attribution_result()
    _emit(report.to_json(result) if fmt is Format.json else report.attribution_md(result), output)


@app.command()
def coverage(
    data: DataDir,
    as_of: AsOf,
    window_days: WindowDays = 30,
    fmt: OutFormat = Format.md,
    output: OutPath = None,
) -> None:
    """Coverage state per asset and per department."""
    result = _load(data).coverage_result(as_of.date(), window_days)
    if fmt is Format.md:
        _emit(report.coverage_md(result), output)
    else:
        _emit(report.to_json(result), output)


@app.command()
def shadow(
    data: DataDir,
    as_of: AsOf,
    window_days: WindowDays = 30,
    fmt: OutFormat = Format.md,
    output: OutPath = None,
) -> None:
    """Devices seen in DHCP or EDR with no CMDB record."""
    result = _load(data).shadow_result(as_of.date(), window_days)
    _emit(report.to_json(result) if fmt is Format.json else report.shadow_md(result), output)


@app.command()
def compare(
    data: DataDir,
    as_of: AsOf,
    window_days: WindowDays = 30,
    fmt: OutFormat = Format.md,
    output: OutPath = None,
) -> None:
    """The naive current-IP join next to the attributed result."""
    result = _load(data).compare_result(as_of.date(), window_days)
    _emit(report.to_json(result) if fmt is Format.json else report.compare_md(result), output)


if __name__ == "__main__":
    app()
