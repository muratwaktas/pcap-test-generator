"""Tests for CLI entrypoints and backward-compatible wrapper scripts."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from pcap_test_generator.cli import main as cli_main

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_cli_list_generate_and_analyze(tmp_path: Path, capsys: object) -> None:
    assert cli_main(["list-scenarios"]) == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    assert "syn_flood" in captured.out
    assert "c2_beacon" in captured.out

    out_pcap = tmp_path / "cli_test.pcap"
    assert (
        cli_main(
            [
                "generate",
                "-o",
                str(out_pcap),
                "-s",
                "syn_flood",
                "--count",
                "60",
            ]
        )
        == 0
    )
    assert out_pcap.exists()

    report_json = tmp_path / "report.json"
    assert (
        cli_main(
            [
                "analyze",
                "-f",
                str(out_pcap),
                "--format",
                "json",
                "-o",
                str(report_json),
            ]
        )
        == 0
    )
    data = json.loads(report_json.read_text(encoding="utf-8"))
    assert data["total_packets"] == 60
    assert any(f["scenario_id"] == "syn_flood" for f in data["findings"])


def test_legacy_wrappers_work_via_subprocess(tmp_path: Path) -> None:
    out_pcap = tmp_path / "legacy.pcap"
    gen_proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "generate_pcap.py"), "-o", str(out_pcap)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert gen_proc.returncode == 0, gen_proc.stderr
    assert out_pcap.exists()

    ana_proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "script.py"),
            "-f",
            str(out_pcap),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ana_proc.returncode == 0, ana_proc.stderr
    payload = json.loads(ana_proc.stdout)
    assert payload["total_packets"] > 0
    assert len(payload["findings"]) >= 10
