"""Tests for streaming PCAP analyzer and anomaly detection rules."""

from __future__ import annotations

from pathlib import Path

import pytest
from scapy.utils import PcapWriter

from pcap_test_generator.analyzer import analyze_pcap
from pcap_test_generator.generator import default_scenario_runs, generate_pcap
from pcap_test_generator.models import AnalyzerThresholds, GeneratorConfig, ScenarioRunConfig


def test_all_10_default_scenarios_trigger_in_combined_capture(tmp_path: Path) -> None:
    pcap_path = tmp_path / "default_mix.pcap"
    generate_pcap(
        GeneratorConfig(
            output_path=pcap_path,
            seed=42,
            scenarios=default_scenario_runs(include_optional=False),
        )
    )

    report = analyze_pcap(pcap_path)
    detected_ids = {f.scenario_id for f in report.findings}

    expected = {
        "ddos_volume",
        "port_scan",
        "syn_flood",
        "ssh_bruteforce",
        "icmp_flood",
        "dns_tunnel",
        "risky_ports",
        "large_packets",
        "udp_spike",
        "botnet_distributed",
    }
    assert expected.issubset(detected_ids), f"Missing detections: {expected - detected_ids}"


def test_optional_scenarios_trigger_individually(tmp_path: Path) -> None:
    for scenario_name in ("arp_spoof", "c2_beacon", "dns_dga", "ipv6_icmp"):
        pcap_path = tmp_path / f"{scenario_name}.pcap"
        generate_pcap(
            GeneratorConfig(
                output_path=pcap_path,
                seed=42,
                scenarios=[ScenarioRunConfig(name=scenario_name)],
            )
        )
        report = analyze_pcap(pcap_path)
        detected_ids = {f.scenario_id for f in report.findings}
        assert scenario_name in detected_ids, (
            f"Expected {scenario_name} to trigger, got {detected_ids}"
        )


def test_baseline_normal_produces_zero_false_positives(tmp_path: Path) -> None:
    pcap_path = tmp_path / "baseline.pcap"
    generate_pcap(
        GeneratorConfig(
            output_path=pcap_path,
            seed=42,
            scenarios=[ScenarioRunConfig(name="baseline_normal", count=60)],
        )
    )

    report = analyze_pcap(pcap_path)
    assert report.total_packets == 60
    assert report.findings == []


def test_custom_thresholds_suppress_findings(tmp_path: Path) -> None:
    pcap_path = tmp_path / "icmp.pcap"
    generate_pcap(
        GeneratorConfig(
            output_path=pcap_path,
            scenarios=[ScenarioRunConfig(name="icmp_flood", count=35)],
        )
    )

    strict_report = analyze_pcap(
        pcap_path, thresholds=AnalyzerThresholds(icmp_flood_min_packets=30)
    )
    relaxed_report = analyze_pcap(
        pcap_path,
        thresholds=AnalyzerThresholds(icmp_flood_min_packets=100, ddos_traffic_ratio=0.99),
    )

    assert any(f.scenario_id == "icmp_flood" for f in strict_report.findings)
    assert not any(f.scenario_id == "icmp_flood" for f in relaxed_report.findings)


def test_empty_and_missing_pcap_handling(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.pcap"
    with pytest.raises(FileNotFoundError):
        analyze_pcap(missing)

    empty_pcap = tmp_path / "empty.pcap"
    writer = PcapWriter(str(empty_pcap), append=False)
    writer.close()

    report = analyze_pcap(empty_pcap)
    assert report.total_packets == 0
    assert report.findings == []
