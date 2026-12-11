"""Unified command-line interface for pcap-test-generator."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path

import yaml

from pcap_test_generator.analyzer import analyze_pcap
from pcap_test_generator.benchmark import (
    benchmark_report,
    benchmark_suricata_eve,
    format_benchmark,
)
from pcap_test_generator.ctf import generate_ctf_kit, verify_ctf_answers
from pcap_test_generator.evasion import list_evasion_profiles
from pcap_test_generator.generator import (
    default_scenario_runs,
    generate_pcap,
    load_config,
    load_ground_truth,
)
from pcap_test_generator.models import AnalyzerThresholds, GeneratorConfig, ScenarioRunConfig
from pcap_test_generator.pcap_ops import inject_into_pcap, sanitize_pcap
from pcap_test_generator.reporters import format_report, write_report
from pcap_test_generator.rules_exporter import export_rules
from pcap_test_generator.scenarios import list_scenarios
from pcap_test_generator.storylines import build_storyline_config, list_storylines


def _load_thresholds(path: str | Path) -> AnalyzerThresholds:
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    data = json.loads(raw) if p.suffix.lower() == ".json" else yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Thresholds file {p} must contain a mapping.")
    valid_fields = set(AnalyzerThresholds.__dataclass_fields__)
    filtered = {k: v for k, v in data.items() if k in valid_fields}
    for tuple_field in ("bruteforce_ports", "risky_ports"):
        if tuple_field in filtered and isinstance(filtered[tuple_field], list):
            filtered[tuple_field] = tuple(int(x) for x in filtered[tuple_field])
    return AnalyzerThresholds(**filtered)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pcap-gen",
        description=(
            "Synthetic PCAP test traffic generator, digital twin simulator, "
            "evasion lab, and streaming anomaly analyzer."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # --- generate ---
    gen = sub.add_parser("generate", help="Generate synthetic PCAP test traffic")
    gen.add_argument("-o", "--output", default="test_traffic.pcap", help="Output .pcap path")
    gen.add_argument("-c", "--config", help="YAML/JSON configuration file path")
    gen.add_argument(
        "--storyline",
        help="Built-in kill-chain storyline name or YAML/JSON storyline path",
    )
    gen.add_argument(
        "-s",
        "--scenario",
        action="append",
        help="Scenario name to include (can be repeated)",
    )
    gen.add_argument(
        "--all-scenarios",
        action="store_true",
        help="Include all registered scenarios (including optional baseline/C2/ARP/IPv6)",
    )
    gen.add_argument("--count", type=int, help="Override packet count for selected scenarios")
    gen.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")
    gen.add_argument(
        "--interleave",
        action="store_true",
        help="Chronologically interleave scenario timelines instead of running sequentially",
    )
    gen.add_argument("--evasion", help="Apply an adversarial evasion profile to attack scenarios")
    gen.add_argument(
        "--topology",
        help="Apply a digital twin topology ('corp_default' or YAML/JSON path)",
    )
    gen.add_argument("--ground-truth", help="Write ground_truth.json manifest to this path")
    gen.add_argument("--split-dir", help="Also write one .pcap file per scenario in this directory")

    # --- analyze ---
    ana = sub.add_parser("analyze", help="Analyze a PCAP file for traffic stats and anomalies")
    ana.add_argument("-f", "--file", required=True, help="Path to the .pcap file to analyze")
    ana.add_argument(
        "--format",
        choices=["text", "json", "csv", "markdown"],
        default="text",
        help="Output report format",
    )
    ana.add_argument("-o", "--output", help="Optional path to save the report")
    ana.add_argument(
        "--thresholds",
        help="Optional YAML/JSON file with analyzer threshold overrides",
    )
    ana.add_argument("--benchmark", help="Optional ground_truth.json to score detection accuracy")
    ana.add_argument("--no-color", action="store_true", help="Disable ANSI colors in text output")

    # --- benchmark ---
    bm = sub.add_parser(
        "benchmark",
        help="Benchmark analyzer or Suricata eve.json against ground_truth.json",
    )
    bm.add_argument("--ground-truth", required=True, help="Path to ground_truth.json")
    bm_target = bm.add_mutually_exclusive_group(required=True)
    bm_target.add_argument("-f", "--pcap", help="PCAP file to run through internal analyzer")
    bm_target.add_argument("--eve-json", help="Suricata eve.json alert log to evaluate")
    bm.add_argument("--format", choices=["text", "json"], default="text", help="Output format")

    # --- sanitize ---
    san = sub.add_parser("sanitize", help="Anonymize IPs, MACs, and optional payloads in a PCAP")
    san.add_argument("-i", "--input", required=True, help="Input .pcap path")
    san.add_argument("-o", "--output", required=True, help="Sanitized output .pcap path")
    san.add_argument("--seed", type=int, default=42, help="Deterministic anonymization seed")
    san.add_argument("--scrub-payload", action="store_true", help="Mask L7 Raw payload bytes")

    # --- inject ---
    inj = sub.add_parser(
        "inject",
        help="Surgically inject synthetic scenarios or storylines into a real background PCAP",
    )
    inj.add_argument("-b", "--background", required=True, help="Background .pcap path")
    inj.add_argument("-o", "--output", required=True, help="Hybrid output .pcap path")
    inj.add_argument("-s", "--scenario", action="append", help="Scenario to inject (repeatable)")
    inj.add_argument("--storyline", help="Kill-chain storyline name/path to inject")
    inj.add_argument("--offset", type=float, default=2.0, help="Seconds after background start")
    inj.add_argument("--evasion", help="Evasion profile to apply to injected scenarios")
    inj.add_argument("--topology", help="Topology preset/file for injected packets")
    inj.add_argument("--ground-truth", help="Output path for hybrid ground_truth.json")
    inj.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")

    # --- export-rules ---
    exp = sub.add_parser(
        "export-rules",
        help="Export Suricata, Sigma, or Wireshark detection rules from a PCAP",
    )
    exp.add_argument("-f", "--file", required=True, help="PCAP file to analyze for rule generation")
    exp.add_argument(
        "--format",
        choices=["suricata", "sigma", "wireshark"],
        default="suricata",
        help="Rule format",
    )
    exp.add_argument("-o", "--output", help="Optional path to save generated rules")
    exp.add_argument("--sid-start", type=int, default=9000001, help="Starting Suricata SID")

    # --- ctf / verify-ctf ---
    ctf = sub.add_parser(
        "ctf",
        help="Generate a Blue Team / SOC investigation challenge kit (PCAP + questions + key)",
    )
    ctf.add_argument("-o", "--output-dir", required=True, help="Directory for the CTF kit")
    ctf.add_argument("--storyline", default="apt_intrusion", help="Storyline name or path")
    ctf.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")
    ctf.add_argument("--evasion", help="Optional evasion profile")
    ctf.add_argument("--topology", help="Optional digital twin topology")

    vctf = sub.add_parser("verify-ctf", help="Verify submitted CTF answers against answer_key.json")
    vctf.add_argument("--answer-key", required=True, help="Path to answer_key.json")
    vctf.add_argument("--answers", required=True, help="Path to submitted answers JSON")
    vctf.add_argument("--format", choices=["text", "json"], default="text", help="Output format")

    # --- discovery commands ---
    sub.add_parser("list-scenarios", help="List available traffic generation scenarios")
    sub.add_parser("list-storylines", help="List built-in multi-stage kill-chain storylines")
    sub.add_parser("list-evasions", help="List adversarial evasion profiles")
    return parser


def handle_generate(args: argparse.Namespace) -> int:
    if args.storyline:
        cfg = build_storyline_config(
            args.storyline,
            output_path=Path(args.output),
            seed=args.seed,
            evasion=args.evasion,
            topology=args.topology,
            ground_truth_path=Path(args.ground_truth) if args.ground_truth else None,
        )
        if args.split_dir:
            cfg.split_dir = Path(args.split_dir)
    elif args.config:
        cfg = load_config(args.config)
        if args.output != "test_traffic.pcap":
            cfg.output_path = Path(args.output)
        if args.split_dir:
            cfg.split_dir = Path(args.split_dir)
        if args.ground_truth:
            cfg.ground_truth_path = Path(args.ground_truth)
        if args.topology:
            cfg.topology_name_or_path = args.topology
        if args.interleave:
            cfg.interleave = True
        if args.evasion:
            for r in cfg.scenarios:
                if r.name != "baseline_normal" and not r.evasion:
                    r.evasion = args.evasion
    else:
        if args.scenario:
            runs = [
                ScenarioRunConfig(name=s, count=args.count, evasion=args.evasion)
                for s in args.scenario
            ]
        else:
            runs = default_scenario_runs(include_optional=args.all_scenarios)
            for run in runs:
                if args.count is not None:
                    run.count = args.count
                if args.evasion and run.name != "baseline_normal":
                    run.evasion = args.evasion
        cfg = GeneratorConfig(
            output_path=Path(args.output),
            seed=args.seed,
            interleave=args.interleave,
            scenarios=runs,
            split_dir=Path(args.split_dir) if args.split_dir else None,
            ground_truth_path=Path(args.ground_truth) if args.ground_truth else None,
            topology_name_or_path=args.topology,
        )

    summary = generate_pcap(cfg)
    print(
        f"[+] Generated {summary.output_path} "
        f"({summary.total_packets} packets, {summary.total_bytes} bytes)"
    )
    for name, count in summary.scenario_packet_counts.items():
        print(f"    - {name}: {count} packets")
    if summary.split_files:
        print(f"[+] Wrote {len(summary.split_files)} individual scenario PCAPs to {cfg.split_dir}")
    if summary.ground_truth_path:
        print(f"[+] Ground-truth manifest written to {summary.ground_truth_path}")
    return 0


def handle_analyze(args: argparse.Namespace) -> int:
    thresholds = _load_thresholds(args.thresholds) if args.thresholds else None
    report = analyze_pcap(args.file, thresholds=thresholds)
    rendered = format_report(report, fmt=args.format, use_color=not args.no_color)
    print(rendered)
    if args.output:
        saved = write_report(report, args.output, fmt=args.format)
        print(f"[+] Report saved to {saved}")
    if args.benchmark:
        manifest = load_ground_truth(args.benchmark)
        bm_result = benchmark_report(manifest, report)
        print("\n" + format_benchmark(bm_result))
    return 0


def handle_benchmark(args: argparse.Namespace) -> int:
    manifest = load_ground_truth(args.ground_truth)
    if args.pcap:
        report = analyze_pcap(args.pcap)
        result = benchmark_report(manifest, report)
    else:
        result = benchmark_suricata_eve(manifest, args.eve_json)
    print(format_benchmark(result, fmt=args.format))
    return 0


def handle_sanitize(args: argparse.Namespace) -> int:
    stats = sanitize_pcap(
        args.input,
        args.output,
        seed=args.seed,
        scrub_payload=args.scrub_payload,
    )
    print(
        f"[+] Sanitized {stats['packets']} packets -> {args.output} "
        f"(IPv4={stats['anonymized_ipv4']}, IPv6={stats['anonymized_ipv6']}, "
        f"MAC={stats['anonymized_macs']})"
    )
    return 0


def handle_inject(args: argparse.Namespace) -> int:
    if args.storyline:
        st_cfg = build_storyline_config(
            args.storyline,
            seed=args.seed,
            evasion=args.evasion,
            topology=args.topology,
        )
        runs = [r for r in st_cfg.scenarios if r.name != "baseline_normal"]
    elif args.scenario:
        runs = [ScenarioRunConfig(name=s, evasion=args.evasion) for s in args.scenario]
    else:
        raise ValueError("Provide either --storyline or at least one --scenario for injection.")

    summary = inject_into_pcap(
        args.background,
        args.output,
        runs,
        seed=args.seed,
        offset_seconds=args.offset,
        topology=args.topology,
        ground_truth_path=args.ground_truth,
    )
    print(
        f"[+] Injected {len(runs)} scenario(s) into {args.output} "
        f"({summary.total_packets} total packets)"
    )
    if summary.ground_truth_path:
        print(f"[+] Hybrid ground-truth saved to {summary.ground_truth_path}")
    return 0


def handle_export_rules(args: argparse.Namespace) -> int:
    report = analyze_pcap(args.file)
    rules_text = export_rules(report, fmt=args.format, sid_start=args.sid_start)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rules_text, encoding="utf-8")
        print(f"[+] Exported {args.format} rules to {out_path}")
    else:
        print(rules_text)
    return 0


def handle_ctf(args: argparse.Namespace) -> int:
    summary = generate_ctf_kit(
        args.output_dir,
        storyline=args.storyline,
        seed=args.seed,
        evasion=args.evasion,
        topology=args.topology,
    )
    print(f"[+] Generated SOC CTF kit in {summary.output_dir}")
    print(f"    - PCAP:         {summary.pcap_path}")
    print(f"    - Challenge:    {summary.challenge_md_path}")
    print(f"    - Ground Truth: {summary.ground_truth_path}")
    print(f"    - Answer Key:   {summary.answer_key_path} ({len(summary.questions)} questions)")
    return 0


def handle_verify_ctf(args: argparse.Namespace) -> int:
    graded = verify_ctf_answers(args.answer_key, args.answers)
    if args.format == "json":
        print(json.dumps(graded, indent=2))
    else:
        print(f"CTF Score: {graded['correct']}/{graded['total']} ({graded['score_percent']}%)")
        for item in graded["details"]:
            status = "PASS" if item["passed"] else "FAIL"
            print(f"  - [{status}] {item['question_id']}: submitted={item['submitted']!r}")
    return 0


def handle_list_scenarios() -> int:
    specs = list_scenarios(include_optional=True)
    print(f"Registered scenarios ({len(specs)}):")
    for spec in specs:
        default_tag = "default" if spec.enabled_by_default else "optional"
        mitre = spec.mitre_id or "-"
        print(
            f"  - {spec.name:<20} [{spec.category:<17} | {default_tag:<8} | "
            f"{mitre:<9} | count={spec.default_count:<3}] {spec.description}"
        )
    return 0


def handle_list_storylines() -> int:
    specs = list_storylines()
    print(f"Built-in kill-chain storylines ({len(specs)}):")
    for spec in specs:
        phases = " -> ".join(p.scenario.name for p in spec.phases)
        print(f"  - {spec.name:<18} ({len(spec.phases)} phases: {phases})")
        print(f"      {spec.description}")
    return 0


def handle_list_evasions() -> int:
    profiles = list_evasion_profiles()
    print(f"Adversarial evasion profiles ({len(profiles)}):")
    for prof in profiles:
        print(f"  - {prof.name:<18} {prof.description}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "generate": lambda: handle_generate(args),
        "analyze": lambda: handle_analyze(args),
        "benchmark": lambda: handle_benchmark(args),
        "sanitize": lambda: handle_sanitize(args),
        "inject": lambda: handle_inject(args),
        "export-rules": lambda: handle_export_rules(args),
        "ctf": lambda: handle_ctf(args),
        "verify-ctf": lambda: handle_verify_ctf(args),
        "list-scenarios": handle_list_scenarios,
        "list-storylines": handle_list_storylines,
        "list-evasions": handle_list_evasions,
    }
    handler = handlers.get(args.command)
    return handler() if handler else 1


if __name__ == "__main__":
    raise SystemExit(main())
