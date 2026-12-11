"""Tests for benchmark engine, PCAP sanitize/inject, rule exporter, CTF, and new CLI."""

from __future__ import annotations

import json
from pathlib import Path

from scapy.layers.inet import IP
from scapy.packet import Raw
from scapy.utils import rdpcap

from pcap_test_generator.analyzer import analyze_pcap
from pcap_test_generator.benchmark import (
    benchmark_report,
    benchmark_suricata_eve,
    format_benchmark,
)
from pcap_test_generator.cli import main as cli_main
from pcap_test_generator.ctf import generate_ctf_kit, verify_ctf_answers
from pcap_test_generator.generator import generate_pcap, load_ground_truth
from pcap_test_generator.models import GeneratorConfig, ScenarioRunConfig
from pcap_test_generator.pcap_ops import inject_into_pcap, sanitize_pcap
from pcap_test_generator.rules_exporter import export_rules
from pcap_test_generator.storylines import build_storyline_config


def test_ground_truth_and_benchmark_internal_and_suricata(tmp_path: Path) -> None:
    pcap_path = tmp_path / "apt.pcap"
    gt_path = tmp_path / "apt_gt.json"
    cfg = build_storyline_config(
        "apt_intrusion",
        output_path=pcap_path,
        seed=42,
        ground_truth_path=gt_path,
    )
    generate_pcap(cfg)

    manifest = load_ground_truth(gt_path)
    report = analyze_pcap(pcap_path)
    bm = benchmark_report(manifest, report)

    assert bm.true_positives == 5
    assert bm.false_negatives == 0
    assert bm.recall == 1.0
    assert "Precision=" in format_benchmark(bm)

    # Suricata eve.json simulation
    eve_path = tmp_path / "eve.json"
    eve_lines = [
        json.dumps(
            {
                "event_type": "alert",
                "alert": {
                    "signature": "Port Scan Detected",
                    "metadata": {"scenario_id": ["port_scan"]},
                },
            }
        ),
        json.dumps(
            {
                "event_type": "alert",
                "alert": {"signature": "SSH Brute Force Attempt"},
            }
        ),
    ]
    eve_path.write_text("\n".join(eve_lines), encoding="utf-8")
    suri_bm = benchmark_suricata_eve(manifest, eve_path)
    assert suri_bm.true_positives == 2
    assert suri_bm.false_negatives == 3


def test_sanitize_and_inject_pcap(tmp_path: Path) -> None:
    bg_pcap = tmp_path / "bg.pcap"
    generate_pcap(
        GeneratorConfig(
            output_path=bg_pcap,
            seed=42,
            scenarios=[ScenarioRunConfig(name="baseline_normal", count=30)],
        )
    )

    san_pcap = tmp_path / "sanitized.pcap"
    stats = sanitize_pcap(bg_pcap, san_pcap, seed=7, scrub_payload=True)
    assert stats["packets"] == 30
    assert stats["anonymized_ipv4"] >= 2
    san_pkts = rdpcap(str(san_pcap))
    for pkt in san_pkts:
        if IP in pkt:
            assert not str(pkt[IP].src).startswith("192.168.")
        if Raw in pkt:
            assert set(pkt[Raw].load) == {ord("X")}

    hybrid_pcap = tmp_path / "hybrid.pcap"
    hybrid_gt = tmp_path / "hybrid_gt.json"
    summary = inject_into_pcap(
        bg_pcap,
        hybrid_pcap,
        [
            ScenarioRunConfig(name="syn_flood", count=60),
            ScenarioRunConfig(name="port_scan", count=18, start_offset=1.0),
        ],
        ground_truth_path=hybrid_gt,
    )
    assert summary.total_packets == 30 + 60 + 18
    assert hybrid_gt.exists()

    hybrid_pkts = rdpcap(str(hybrid_pcap))
    times = [float(p.time) for p in hybrid_pkts]
    assert times == sorted(times)

    report = analyze_pcap(hybrid_pcap)
    detected = {f.scenario_id for f in report.findings}
    assert {"syn_flood", "port_scan"}.issubset(detected)


def test_export_rules_formats(tmp_path: Path) -> None:
    pcap_path = tmp_path / "mix.pcap"
    generate_pcap(
        GeneratorConfig(
            output_path=pcap_path,
            scenarios=[
                ScenarioRunConfig(name="syn_flood", count=60),
                ScenarioRunConfig(name="dns_tunnel", count=45),
            ],
        )
    )
    report = analyze_pcap(pcap_path)

    suri = export_rules(report, fmt="suricata")
    assert "alert tcp" in suri and "sid:9000001" in suri

    sigma = export_rules(report, fmt="sigma")
    assert "logsource:" in sigma and "attack." in sigma

    wireshark = export_rules(report, fmt="wireshark")
    assert "tcp.flags.syn == 1" in wireshark


def test_ctf_kit_generation_and_verification(tmp_path: Path) -> None:
    kit_dir = tmp_path / "soc_lab"
    kit = generate_ctf_kit(kit_dir, storyline="apt_intrusion", seed=42)

    assert kit.pcap_path.exists()
    assert kit.challenge_md_path.exists()
    assert kit.ground_truth_path.exists()
    assert kit.answer_key_path.exists()
    assert len(kit.questions) >= 5

    perfect = verify_ctf_answers(kit.answer_key_path, kit.answer_key_path)
    assert perfect["score_percent"] == 100.0

    wrong_file = tmp_path / "wrong.json"
    wrong_file.write_text(json.dumps({"q1_first_attacker_ip": "1.2.3.4"}), encoding="utf-8")
    partial = verify_ctf_answers(kit.answer_key_path, wrong_file)
    assert partial["score_percent"] == 0.0


def test_extended_cli_subcommands(tmp_path: Path, capsys: object) -> None:
    assert cli_main(["list-storylines"]) == 0
    assert cli_main(["list-evasions"]) == 0

    gt_file = tmp_path / "cli_gt.json"
    out_pcap = tmp_path / "cli_story.pcap"
    assert (
        cli_main(
            [
                "generate",
                "--storyline",
                "ddos_campaign",
                "--topology",
                "corp_default",
                "-o",
                str(out_pcap),
                "--ground-truth",
                str(gt_file),
            ]
        )
        == 0
    )
    assert cli_main(["benchmark", "--ground-truth", str(gt_file), "-f", str(out_pcap)]) == 0

    rules_file = tmp_path / "out.rules"
    assert (
        cli_main(
            [
                "export-rules",
                "-f",
                str(out_pcap),
                "--format",
                "suricata",
                "-o",
                str(rules_file),
            ]
        )
        == 0
    )
    assert rules_file.exists()

    ctf_dir = tmp_path / "ctf_cli"
    assert cli_main(["ctf", "-o", str(ctf_dir), "--storyline", "ransomware_prep"]) == 0
    assert (
        cli_main(
            [
                "verify-ctf",
                "--answer-key",
                str(ctf_dir / "answer_key.json"),
                "--answers",
                str(ctf_dir / "answer_key.json"),
            ]
        )
        == 0
    )
    _ = capsys.readouterr()  # type: ignore[attr-defined]
