"""Streaming PCAP generator, timeline interleaver, and ground-truth writer."""

from __future__ import annotations

import heapq
import json
import random
from collections.abc import Iterator
from dataclasses import asdict
from pathlib import Path
from typing import Any

import yaml
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet
from scapy.utils import PcapWriter

from pcap_test_generator.evasion import apply_evasion
from pcap_test_generator.models import (
    GenerationSummary,
    GeneratorConfig,
    GroundTruthEntry,
    GroundTruthManifest,
    ScenarioRunConfig,
)
from pcap_test_generator.scenarios import SCENARIO_REGISTRY
from pcap_test_generator.topology import TopologySimulator, load_topology


def default_scenario_runs(include_optional: bool = False) -> list[ScenarioRunConfig]:
    """Build default scenario run configs from the scenario registry."""
    runs: list[ScenarioRunConfig] = []
    for spec, _ in SCENARIO_REGISTRY.values():
        if include_optional or spec.enabled_by_default:
            runs.append(ScenarioRunConfig(name=spec.name, count=spec.default_count))
    return runs


def load_config(config_path: str | Path) -> GeneratorConfig:
    """Load a GeneratorConfig from a YAML or JSON file."""
    path = Path(config_path)
    raw_text = path.read_text(encoding="utf-8")
    data = json.loads(raw_text) if path.suffix.lower() == ".json" else yaml.safe_load(raw_text)

    if not isinstance(data, dict):
        raise ValueError(f"Configuration file {path} must contain a mapping at the root.")

    scenarios_raw = data.get("scenarios", [])
    if not isinstance(scenarios_raw, list) or not scenarios_raw:
        raise ValueError("Configuration must define a non-empty 'scenarios' list.")

    runs: list[ScenarioRunConfig] = []
    for item in scenarios_raw:
        if isinstance(item, str):
            runs.append(ScenarioRunConfig(name=item))
            continue
        if not isinstance(item, dict) or "name" not in item:
            raise ValueError(f"Invalid scenario entry: {item!r}")
        runs.append(
            ScenarioRunConfig(
                name=str(item["name"]),
                count=item.get("count"),
                src_ip=item.get("src_ip"),
                dst_ip=item.get("dst_ip"),
                dport=item.get("dport"),
                start_offset=float(item.get("start_offset", 0.0)),
                evasion=item.get("evasion"),
                evasion_params=dict(item.get("evasion_params") or {}),
                params=dict(item.get("params") or {}),
            )
        )

    split_dir_raw: Any = data.get("split_dir")
    gt_raw: Any = data.get("ground_truth_path")
    return GeneratorConfig(
        output_path=Path(data.get("output_path", "test_traffic.pcap")),
        seed=data.get("seed", 42),
        base_time=float(data.get("base_time", 1700000000.0)),
        interleave=bool(data.get("interleave", False)),
        scenarios=runs,
        split_dir=Path(split_dir_raw) if split_dir_raw else None,
        ground_truth_path=Path(gt_raw) if gt_raw else None,
        topology_name_or_path=data.get("topology"),
    )


def save_ground_truth(manifest: GroundTruthManifest, output_path: str | Path) -> Path:
    """Serialize a GroundTruthManifest to JSON on disk."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(manifest), indent=2), encoding="utf-8")
    return path


def load_ground_truth(path: str | Path) -> GroundTruthManifest:
    """Load a GroundTruthManifest from a JSON file."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = [GroundTruthEntry(**item) for item in raw.get("entries", [])]
    return GroundTruthManifest(
        pcap_path=str(raw["pcap_path"]),
        seed=raw.get("seed"),
        total_packets=int(raw["total_packets"]),
        malicious_packets=int(raw["malicious_packets"]),
        benign_packets=int(raw["benign_packets"]),
        storyline=raw.get("storyline"),
        topology=raw.get("topology"),
        entries=entries,
    )


def _validate_runs(runs: list[ScenarioRunConfig]) -> list[ScenarioRunConfig]:
    if not runs:
        return default_scenario_runs(include_optional=False)

    for run in runs:
        if run.name not in SCENARIO_REGISTRY:
            available = ", ".join(sorted(SCENARIO_REGISTRY))
            raise ValueError(f"Unknown scenario '{run.name}'. Available: {available}")
        if run.count is not None and run.count <= 0:
            raise ValueError(f"Scenario '{run.name}' count must be positive, got {run.count}.")
    return runs


class _EntryAccumulator:
    """Collects runtime telemetry for one scenario run to build a GroundTruthEntry."""

    def __init__(self, run: ScenarioRunConfig) -> None:
        spec, _ = SCENARIO_REGISTRY[run.name]
        self.scenario_id = run.name
        self.mitre_id = spec.mitre_id
        self.mitre_tactic = spec.mitre_tactic
        self.is_malicious = spec.category != "baseline"
        self.evasion_profile = run.evasion
        self.phase_name = run.params.get("_phase_name")
        self.start_time: float | None = None
        self.end_time: float | None = None
        self.packet_count = 0
        self.byte_count = 0
        self.source_ips: set[str] = set()
        self.target_ips: set[str] = set()
        self.target_ports: set[int] = set()

    def observe(self, pkt: Packet) -> None:
        ts = float(pkt.time)
        if self.start_time is None or ts < self.start_time:
            self.start_time = ts
        if self.end_time is None or ts > self.end_time:
            self.end_time = ts
        self.packet_count += 1
        self.byte_count += len(pkt)
        if IP in pkt:
            self.source_ips.add(str(pkt[IP].src))
            self.target_ips.add(str(pkt[IP].dst))
        elif IPv6 in pkt:
            self.source_ips.add(str(pkt[IPv6].src))
            self.target_ips.add(str(pkt[IPv6].dst))
        if TCP in pkt:
            self.target_ports.add(int(pkt[TCP].dport))
        elif UDP in pkt:
            self.target_ports.add(int(pkt[UDP].dport))

    def to_entry(self) -> GroundTruthEntry:
        return GroundTruthEntry(
            scenario_id=self.scenario_id,
            mitre_id=self.mitre_id,
            mitre_tactic=self.mitre_tactic,
            is_malicious=self.is_malicious,
            start_time=round(self.start_time or 0.0, 6),
            end_time=round(self.end_time or 0.0, 6),
            packet_count=self.packet_count,
            byte_count=self.byte_count,
            source_ips=sorted(self.source_ips),
            target_ips=sorted(self.target_ips),
            target_ports=sorted(self.target_ports),
            evasion_profile=self.evasion_profile,
            phase_name=str(self.phase_name) if self.phase_name else None,
        )


def _build_scenario_stream(
    run: ScenarioRunConfig,
    rng: random.Random,
    start_time: float,
    topo_sim: TopologySimulator | None,
) -> Iterator[Packet]:
    spec, builder = SCENARIO_REGISTRY[run.name]
    count = run.count if run.count is not None else spec.default_count
    pkt_iter = builder(count, rng, start_time, run)
    if run.evasion and spec.category != "baseline":
        pkt_iter = apply_evasion(pkt_iter, run.evasion, rng, run.evasion_params)
    if topo_sim is not None:
        pkt_iter = (topo_sim.transform(pkt) for pkt in pkt_iter)
    return pkt_iter


def generate_pcap(config: GeneratorConfig | None = None) -> GenerationSummary:
    """Stream synthetic packets for configured scenarios into PCAP file(s)."""
    cfg = config or GeneratorConfig()
    runs = _validate_runs(cfg.scenarios)
    rng = random.Random(cfg.seed)

    topo_sim: TopologySimulator | None = None
    if cfg.topology_name_or_path:
        topo_sim = TopologySimulator(load_topology(cfg.topology_name_or_path))

    output_path = Path(cfg.output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    split_files: dict[str, Path] = {}
    if cfg.split_dir is not None:
        cfg.split_dir.mkdir(parents=True, exist_ok=True)

    scenario_counts: dict[str, int] = {}
    accumulators: list[_EntryAccumulator] = []
    total_packets = 0

    writer = PcapWriter(str(output_path), append=False, sync=False)
    try:
        if cfg.interleave:
            split_writers: dict[int, PcapWriter] = {}
            try:
                tagged_streams: list[Iterator[tuple[float, int, int, Packet]]] = []
                for idx, run in enumerate(runs):
                    acc = _EntryAccumulator(run)
                    accumulators.append(acc)
                    run_rng = random.Random(
                        None if cfg.seed is None else (cfg.seed * 1009 + idx)
                    )
                    if cfg.split_dir is not None:
                        split_path = cfg.split_dir / f"{run.name}.pcap"
                        split_files[run.name] = split_path
                        split_writers[idx] = PcapWriter(
                            str(split_path), append=False, sync=False
                        )
                    stream = _build_scenario_stream(
                        run, run_rng, cfg.base_time + run.start_offset, topo_sim
                    )

                    def _tagged(
                        s: Iterator[Packet],
                        run_idx: int,
                    ) -> Iterator[tuple[float, int, int, Packet]]:
                        for pkt_idx, pkt in enumerate(s):
                            yield (float(pkt.time), run_idx, pkt_idx, pkt)

                    tagged_streams.append(_tagged(stream, idx))

                for _, run_idx, _, pkt in heapq.merge(*tagged_streams, key=lambda item: item[:3]):
                    writer.write(pkt)
                    if run_idx in split_writers:
                        split_writers[run_idx].write(pkt)
                    accumulators[run_idx].observe(pkt)
                    total_packets += 1
            finally:
                for sw in split_writers.values():
                    sw.close()

            for acc in accumulators:
                scenario_counts[acc.scenario_id] = (
                    scenario_counts.get(acc.scenario_id, 0) + acc.packet_count
                )
        else:
            current_time = cfg.base_time
            for run in runs:
                acc = _EntryAccumulator(run)
                accumulators.append(acc)
                split_writer: PcapWriter | None = None
                if cfg.split_dir is not None:
                    split_path = cfg.split_dir / f"{run.name}.pcap"
                    split_files[run.name] = split_path
                    split_writer = PcapWriter(str(split_path), append=False, sync=False)

                last_time = current_time + run.start_offset
                try:
                    for pkt in _build_scenario_stream(
                        run, rng, current_time + run.start_offset, topo_sim
                    ):
                        writer.write(pkt)
                        if split_writer is not None:
                            split_writer.write(pkt)
                        acc.observe(pkt)
                        total_packets += 1
                        last_time = float(pkt.time)
                finally:
                    if split_writer is not None:
                        split_writer.close()

                scenario_counts[run.name] = scenario_counts.get(run.name, 0) + acc.packet_count
                current_time = max(current_time, last_time) + 1.0
    finally:
        writer.close()

    entries = [acc.to_entry() for acc in accumulators]
    malicious_packets = sum(e.packet_count for e in entries if e.is_malicious)
    benign_packets = sum(e.packet_count for e in entries if not e.is_malicious)

    manifest = GroundTruthManifest(
        pcap_path=str(output_path),
        seed=cfg.seed,
        total_packets=total_packets,
        malicious_packets=malicious_packets,
        benign_packets=benign_packets,
        topology=cfg.topology_name_or_path,
        entries=entries,
    )
    saved_gt: Path | None = None
    if cfg.ground_truth_path is not None:
        saved_gt = save_ground_truth(manifest, cfg.ground_truth_path)

    total_bytes = output_path.stat().st_size if output_path.exists() else 0
    return GenerationSummary(
        output_path=output_path,
        total_packets=total_packets,
        total_bytes=total_bytes,
        scenario_packet_counts=scenario_counts,
        split_files=split_files,
        ground_truth_path=saved_gt,
        manifest=manifest,
    )
