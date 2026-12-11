"""Tests for adversarial evasion profiles, digital twin topology, and kill-chain storylines."""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import rdpcap

from pcap_test_generator.analyzer import analyze_pcap
from pcap_test_generator.evasion import apply_evasion, list_evasion_profiles
from pcap_test_generator.generator import generate_pcap
from pcap_test_generator.models import GeneratorConfig, ScenarioRunConfig
from pcap_test_generator.scenarios import SCENARIO_REGISTRY
from pcap_test_generator.storylines import build_storyline_config, list_storylines
from pcap_test_generator.topology import TopologySimulator, default_corp_topology, load_topology


def test_evasion_profiles_transform_packets() -> None:
    assert len(list_evasion_profiles()) == 5
    _, builder = SCENARIO_REGISTRY["large_packets"]
    base_cfg = ScenarioRunConfig(name="large_packets", count=4)

    # fragmentation should produce >4 IPv4 fragments and trigger ip_fragmentation detector
    frags = list(
        apply_evasion(
            builder(4, random.Random(1), 1700000000.0, base_cfg),
            "fragmentation",
            random.Random(1),
            {"fragsize": 128},
        )
    )
    assert len(frags) > 4

    # decoy_storm should multiply packets by (decoy_count + 1)
    decoys = list(
        apply_evasion(
            builder(3, random.Random(2), 1700000000.0, base_cfg),
            "decoy_storm",
            random.Random(2),
            {"decoy_count": 3},
        )
    )
    assert len(decoys) == 12

    # low_and_slow stretches timeline
    slow = list(
        apply_evasion(
            builder(4, random.Random(3), 1700000000.0, base_cfg),
            "low_and_slow",
            random.Random(3),
            {"time_multiplier": 30.0},
        )
    )
    assert float(slow[-1].time) - float(slow[0].time) > 5.0

    # jitter_c2 and ttl_manipulation
    jittered = list(
        apply_evasion(
            builder(4, random.Random(4), 1700000000.0, base_cfg),
            "jitter_c2",
            random.Random(4),
        )
    )
    assert len(jittered) == 4

    ttl_varied = list(
        apply_evasion(
            builder(4, random.Random(5), 1700000000.0, base_cfg),
            "ttl_manipulation",
            random.Random(5),
        )
    )
    assert all(IP in p for p in ttl_varied)

    with pytest.raises(ValueError, match="Unknown evasion profile"):
        list(apply_evasion(iter([]), "invalid_profile", random.Random(1)))


def test_fragmentation_evasion_detected_by_analyzer(tmp_path: Path) -> None:
    out = tmp_path / "frag.pcap"
    generate_pcap(
        GeneratorConfig(
            output_path=out,
            scenarios=[ScenarioRunConfig(name="large_packets", count=5, evasion="fragmentation")],
        )
    )
    report = analyze_pcap(out)
    assert any(f.scenario_id == "ip_fragmentation" for f in report.findings)


def test_topology_simulator_nat_ttl_and_custom_yaml(tmp_path: Path) -> None:
    topo = default_corp_topology()
    sim = TopologySimulator(topo)

    outbound = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.168.1.50", dst="8.8.8.8", ttl=64)
        / TCP(sport=50001, dport=443)
    )
    transformed = sim.transform(outbound)
    assert transformed[IP].src == "198.51.100.10"  # NAT translated
    assert transformed[IP].ttl == 59  # 64 - (1 + 4) hops
    assert transformed[Ether].dst == "02:00:00:fe:00:01"

    custom_json = tmp_path / "topo.json"
    custom_json.write_text(
        json.dumps(
            {
                "name": "lab",
                "nat_enabled": False,
                "zones": [
                    {"name": "lan", "cidrs": ["10.0.0.0/8"], "hops_to_core": 2},
                    {"name": "wan", "cidrs": ["0.0.0.0/0"], "hops_to_core": 3},
                ],
            }
        ),
        encoding="utf-8",
    )
    loaded = load_topology(str(custom_json))
    assert loaded.name == "lab"
    assert not loaded.nat_enabled


def test_storylines_interleave_chronologically(tmp_path: Path) -> None:
    assert len(list_storylines()) == 3
    for name in ("apt_intrusion", "ransomware_prep", "ddos_campaign"):
        pcap_path = tmp_path / f"{name}.pcap"
        gt_path = tmp_path / f"{name}_gt.json"
        cfg = build_storyline_config(
            name,
            output_path=pcap_path,
            seed=42,
            ground_truth_path=gt_path,
        )
        summary = generate_pcap(cfg)
        assert summary.total_packets > 0
        assert gt_path.exists()

        pkts = rdpcap(str(pcap_path))
        times = [float(p.time) for p in pkts]
        assert times == sorted(times)

        report = analyze_pcap(pcap_path)
        detected = {f.scenario_id for f in report.findings}
        expected = {
            e.scenario_id
            for e in summary.manifest.entries  # type: ignore[union-attr]
            if e.is_malicious
        }
        assert expected.issubset(detected), f"{name} missed: {expected - detected}"
