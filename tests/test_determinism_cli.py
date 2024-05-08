"""Row order never matters, generation is reproducible, and the CLI wires it all together."""

from __future__ import annotations

import json
import random
import shutil
from pathlib import Path

from typer.testing import CliRunner

from provenclean.cli import app

from .conftest import squash

runner = CliRunner()
INPUTS = ("cmdb.csv", "dhcp_leases.csv", "static_assignments.csv", "scans.csv", "edr_agents.csv")
COMMANDS = (
    ["attribute"],
    ["coverage", "--as-of", "2026-11-20", "--window-days", "30"],
    ["shadow", "--as-of", "2026-11-20", "--window-days", "30"],
    ["compare", "--as-of", "2026-11-20", "--window-days", "30"],
)


def run_all(directory: Path) -> list[str]:
    outputs = []
    for command in COMMANDS:
        for fmt in ("md", "json"):
            result = runner.invoke(app, [*command, "--data", str(directory), "--format", fmt])
            assert result.exit_code == 0, result.output
            outputs.append(result.output)
    return outputs


def test_shuffling_every_input_leaves_all_outputs_byte_identical(
    campus_dir: Path, tmp_path: Path
) -> None:
    shuffled = tmp_path / "shuffled"
    shuffled.mkdir()
    rng = random.Random(11)
    for name in INPUTS:
        lines = (campus_dir / name).read_text().splitlines()
        header, body = lines[0], lines[1:]
        rng.shuffle(body)
        (shuffled / name).write_text("\n".join([header, *body]) + "\n")
    assert (shuffled / "scans.csv").read_text() != (campus_dir / "scans.csv").read_text()
    assert run_all(shuffled) == run_all(campus_dir)


def test_generate_command_writes_all_inputs_and_truth_reproducibly(
    campus_dir: Path, tmp_path: Path
) -> None:
    out = tmp_path / "data"
    result = runner.invoke(app, ["generate", "--seed", "3", "--out", str(out)])
    assert result.exit_code == 0, result.output
    text = squash(result.output)
    assert "cmdb assets: 1200" in text and "static assignments: 128" in text
    assert sorted(p.name for p in out.iterdir()) == sorted([*INPUTS, "truth.json"])
    for name in (*INPUTS, "truth.json"):
        assert (out / name).read_bytes() == (campus_dir / name).read_bytes()


def test_coverage_markdown_lists_departments_and_total(campus_dir: Path) -> None:
    result = runner.invoke(
        app, ["coverage", "-d", str(campus_dir), "--as-of", "2026-11-20", "--window-days", "30"]
    )
    text = squash(result.output)
    assert result.exit_code == 0
    assert "# Coverage as of 2026-11-20 (30-day window)" in text
    assert "| Computer Labs | 440 | 310 | 117 | 13 | 97 | 130 | 10 | 0 | 22 | 70.5% |" in text
    assert "| Total | 1105 | 918 | 146 | 41 | 236 | 187 | 25 | 40 | 80 | 83.1% |" in text


def test_json_output_and_output_file(campus_dir: Path, tmp_path: Path) -> None:
    target = tmp_path / "compare.json"
    result = runner.invoke(
        app,
        [
            "compare",
            "-d",
            str(campus_dir),
            "--as-of",
            "2026-11-20",
            "-f",
            "json",
            "-o",
            str(target),
        ],
    )
    assert result.exit_code == 0 and result.output == ""
    payload = json.loads(target.read_text())
    assert payload["findings"]["misattributed_findings"] == 16118
    assert payload["as_of"] == "2026-11-20"


def test_as_of_is_required_and_data_errors_exit_nonzero(campus_dir: Path, tmp_path: Path) -> None:
    missing = runner.invoke(app, ["coverage", "-d", str(campus_dir)])
    assert missing.exit_code == 2
    empty = tmp_path / "empty"
    empty.mkdir()
    broken = runner.invoke(app, ["attribute", "-d", str(empty)])
    assert broken.exit_code == 1
    assert "missing input file: cmdb.csv" in squash(broken.output)


def test_window_changes_the_denominator(campus_dir: Path, tmp_path: Path) -> None:
    short = tmp_path / "short.json"
    runner.invoke(
        app,
        [
            "coverage",
            "-d",
            str(campus_dir),
            "--as-of",
            "2026-11-20",
            "--window-days",
            "7",
            "-f",
            "json",
            "-o",
            str(short),
        ],
    )
    wide = json.loads(short.read_text())
    assert wide["window_days"] == 7
    assert wide["total"]["authenticated"] < 918


def test_attribute_lists_flagged_scans(campus_dir: Path) -> None:
    result = runner.invoke(app, ["attribute", "-d", str(campus_dir)])
    text = squash(result.output)
    assert "| attributed | 6344 |" in text
    assert "| mac-conflict | 3 |" in text and "| ambiguous | 6 |" in text
    assert "Scans set aside or flagged (9)" in text


def test_copying_inputs_elsewhere_is_enough(campus_dir: Path, tmp_path: Path) -> None:
    copy = tmp_path / "copy"
    copy.mkdir()
    for name in INPUTS:
        shutil.copy(campus_dir / name, copy / name)
    assert run_all(copy)[0] == run_all(campus_dir)[0]


def test_invalid_window_is_rejected(campus_dir: Path) -> None:
    result = runner.invoke(
        app, ["coverage", "-d", str(campus_dir), "--as-of", "2026-11-20", "--window-days", "0"]
    )
    assert result.exit_code == 2
