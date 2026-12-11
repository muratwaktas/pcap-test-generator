"""Tests for PCAP streaming generator and configuration loading."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pcap_test_generator.generator import default_scenario_runs, generate_pcap, load_config
from pcap_test_generator.models import GeneratorConfig, ScenarioRunConfig


def test_generate_default_pcap_and_split_dir(tmp_path: Path) -> None:
    out_pcap = tmp_path / "combined.pcap"
    split_dir = tmp_path / "split"
    cfg = GeneratorConfig(
        output_path=out_pcap,
        seed=42,
        scenarios=default_scenario_runs(include_optional=False),
        split_dir=split_dir,
    )
    summary = generate_pcap(cfg)

    assert out_pcap.exists()
    assert summary.total_packets == sum(summary.scenario_packet_counts.values())
    assert summary.total_bytes > 0
    assert len(summary.split_files) == 10
    for path in summary.split_files.values():
        assert path.exists()


def test_load_yaml_and_json_config(tmp_path: Path) -> None:
    json_cfg_path = tmp_path / "cfg.json"
    json_cfg_path.write_text(
        json.dumps(
            {
                "output_path": str(tmp_path / "out.pcap"),
                "seed": 7,
                "scenarios": [{"name": "syn_flood", "count": 15, "dport": 8443}],
            }
        ),
        encoding="utf-8",
    )

    cfg = load_config(json_cfg_path)
    assert cfg.seed == 7
    assert len(cfg.scenarios) == 1
    assert cfg.scenarios[0].dport == 8443

    repo_yaml = Path(__file__).resolve().parents[1] / "configs" / "default_scenarios.yaml"
    yaml_cfg = load_config(repo_yaml)
    assert len(yaml_cfg.scenarios) == 15


def test_unknown_scenario_and_invalid_count_raise(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Unknown scenario"):
        generate_pcap(
            GeneratorConfig(
                output_path=tmp_path / "bad.pcap",
                scenarios=[ScenarioRunConfig(name="not_a_real_scenario")],
            )
        )

    with pytest.raises(ValueError, match="positive"):
        generate_pcap(
            GeneratorConfig(
                output_path=tmp_path / "bad2.pcap",
                scenarios=[ScenarioRunConfig(name="syn_flood", count=0)],
            )
        )
