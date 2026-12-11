"""Multi-stage Kill-Chain storyline definitions and config builders."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from pcap_test_generator.models import (
    GeneratorConfig,
    ScenarioRunConfig,
    StorylinePhase,
    StorylineSpec,
)

STORYLINE_REGISTRY: dict[str, StorylineSpec] = {
    "apt_intrusion": StorylineSpec(
        name="apt_intrusion",
        description=(
            "Reconnaissance -> SSH Brute-Force -> SMB Lateral Movement -> "
            "C2 Beaconing -> DNS Tunnel Exfiltration (with background traffic)"
        ),
        include_background=True,
        background_count=120,
        phases=(
            StorylinePhase(
                phase_name="1_recon_port_scan",
                delay_seconds=2.0,
                scenario=ScenarioRunConfig(
                    name="port_scan",
                    count=25,
                    src_ip="10.0.0.5",
                    dst_ip="192.168.1.10",
                ),
            ),
            StorylinePhase(
                phase_name="2_ssh_bruteforce",
                delay_seconds=6.0,
                scenario=ScenarioRunConfig(
                    name="ssh_bruteforce",
                    count=25,
                    src_ip="10.0.0.5",
                    dst_ip="192.168.1.10",
                    dport=22,
                ),
            ),
            StorylinePhase(
                phase_name="3_smb_lateral_movement",
                delay_seconds=12.0,
                scenario=ScenarioRunConfig(
                    name="risky_ports",
                    count=20,
                    src_ip="192.168.1.10",
                    dst_ip="192.168.1.20",
                    dport=445,
                ),
            ),
            StorylinePhase(
                phase_name="4_c2_beaconing",
                delay_seconds=16.0,
                scenario=ScenarioRunConfig(
                    name="c2_beacon",
                    count=10,
                    src_ip="192.168.1.20",
                    dst_ip="198.51.100.42",
                    dport=8443,
                ),
            ),
            StorylinePhase(
                phase_name="5_dns_exfiltration",
                delay_seconds=22.0,
                scenario=ScenarioRunConfig(
                    name="dns_tunnel",
                    count=50,
                    src_ip="192.168.1.20",
                    dst_ip="8.8.8.8",
                ),
            ),
        ),
    ),
    "ransomware_prep": StorylineSpec(
        name="ransomware_prep",
        description=(
            "ARP Spoofing -> Internal Discovery -> SMB Spread -> "
            "DGA C2 Lookup -> Large Payload Exfiltration"
        ),
        include_background=True,
        background_count=100,
        phases=(
            StorylinePhase(
                phase_name="1_arp_spoofing",
                delay_seconds=1.5,
                scenario=ScenarioRunConfig(
                    name="arp_spoof",
                    count=12,
                    src_ip="192.168.1.40",
                    dst_ip="192.168.1.1",
                ),
            ),
            StorylinePhase(
                phase_name="2_internal_discovery",
                delay_seconds=5.0,
                scenario=ScenarioRunConfig(
                    name="port_scan",
                    count=20,
                    src_ip="192.168.1.40",
                    dst_ip="192.168.1.50",
                ),
            ),
            StorylinePhase(
                phase_name="3_smb_propagation",
                delay_seconds=9.0,
                scenario=ScenarioRunConfig(
                    name="risky_ports",
                    count=24,
                    src_ip="192.168.1.40",
                    dst_ip="192.168.1.50",
                    dport=445,
                ),
            ),
            StorylinePhase(
                phase_name="4_dga_c2_resolution",
                delay_seconds=13.0,
                scenario=ScenarioRunConfig(
                    name="dns_dga",
                    count=25,
                    src_ip="192.168.1.40",
                    dst_ip="8.8.8.8",
                ),
            ),
            StorylinePhase(
                phase_name="5_staging_exfiltration",
                delay_seconds=18.0,
                scenario=ScenarioRunConfig(
                    name="large_packets",
                    count=8,
                    src_ip="192.168.1.40",
                    dst_ip="198.51.100.77",
                    dport=443,
                ),
            ),
        ),
    ),
    "ddos_campaign": StorylineSpec(
        name="ddos_campaign",
        description=(
            "ICMP Sweep -> TCP SYN Saturation -> UDP Amplification Storm -> "
            "Distributed Botnet Wave"
        ),
        include_background=True,
        background_count=80,
        phases=(
            StorylinePhase(
                phase_name="1_icmp_sweep",
                delay_seconds=1.0,
                scenario=ScenarioRunConfig(
                    name="icmp_flood",
                    count=35,
                    src_ip="10.10.10.10",
                    dst_ip="192.168.1.1",
                ),
            ),
            StorylinePhase(
                phase_name="2_syn_saturation",
                delay_seconds=4.0,
                scenario=ScenarioRunConfig(
                    name="syn_flood",
                    count=80,
                    src_ip="192.168.1.50",
                    dst_ip="192.168.1.1",
                    dport=80,
                ),
            ),
            StorylinePhase(
                phase_name="3_udp_storm",
                delay_seconds=7.0,
                scenario=ScenarioRunConfig(
                    name="udp_spike",
                    count=120,
                    src_ip="192.168.1.77",
                    dst_ip="192.168.1.1",
                    dport=1234,
                ),
            ),
            StorylinePhase(
                phase_name="4_botnet_wave",
                delay_seconds=10.0,
                scenario=ScenarioRunConfig(
                    name="botnet_distributed",
                    count=65,
                    dst_ip="192.168.1.1",
                    dport=80,
                ),
            ),
        ),
    ),
}


def list_storylines() -> list[StorylineSpec]:
    """Return all built-in multi-stage kill-chain storylines."""
    return list(STORYLINE_REGISTRY.values())


def build_storyline_config(
    storyline_name_or_path: str,
    *,
    output_path: Path = Path("test_traffic.pcap"),
    seed: int | None = 42,
    base_time: float = 1700000000.0,
    evasion: str | None = None,
    topology: str | None = None,
    ground_truth_path: Path | None = None,
) -> GeneratorConfig:
    """Build an interleaved GeneratorConfig from a built-in storyline or YAML/JSON file."""
    spec = _resolve_storyline(storyline_name_or_path)
    runs: list[ScenarioRunConfig] = []

    if spec.include_background and spec.background_count > 0:
        runs.append(
            ScenarioRunConfig(
                name="baseline_normal",
                count=spec.background_count,
                start_offset=0.0,
                params={"step_scale": 4.0},
            )
        )

    for phase in spec.phases:
        sc = phase.scenario
        runs.append(
            ScenarioRunConfig(
                name=sc.name,
                count=sc.count,
                src_ip=sc.src_ip,
                dst_ip=sc.dst_ip,
                dport=sc.dport,
                start_offset=phase.delay_seconds,
                evasion=sc.evasion or evasion,
                evasion_params=dict(sc.evasion_params),
                params={**sc.params, "_phase_name": phase.phase_name},
            )
        )

    return GeneratorConfig(
        output_path=output_path,
        seed=seed,
        base_time=base_time,
        interleave=True,
        scenarios=runs,
        ground_truth_path=ground_truth_path,
        topology_name_or_path=topology,
    )


def _resolve_storyline(name_or_path: str) -> StorylineSpec:
    if name_or_path in STORYLINE_REGISTRY:
        return STORYLINE_REGISTRY[name_or_path]

    path = Path(name_or_path)
    if not path.exists():
        available = ", ".join(sorted(STORYLINE_REGISTRY))
        raise ValueError(
            f"Unknown storyline '{name_or_path}'. Built-in: {available} (or pass YAML/JSON path)."
        )

    raw = path.read_text(encoding="utf-8")
    data: Any = json.loads(raw) if path.suffix.lower() == ".json" else yaml.safe_load(raw)
    if not isinstance(data, dict) or "phases" not in data:
        raise ValueError(f"Storyline file {path} must define a 'phases' list.")

    phases: list[StorylinePhase] = []
    for idx, item in enumerate(data["phases"], start=1):
        phases.append(
            StorylinePhase(
                phase_name=str(item.get("phase_name", f"phase_{idx}")),
                delay_seconds=float(item.get("delay_seconds", idx * 2.0)),
                scenario=ScenarioRunConfig(
                    name=str(item["scenario"]),
                    count=item.get("count"),
                    src_ip=item.get("src_ip"),
                    dst_ip=item.get("dst_ip"),
                    dport=item.get("dport"),
                    evasion=item.get("evasion"),
                    params=dict(item.get("params") or {}),
                ),
            )
        )

    return StorylineSpec(
        name=str(data.get("name", path.stem)),
        description=str(data.get("description", "Custom kill-chain storyline")),
        phases=tuple(phases),
        include_background=bool(data.get("include_background", True)),
        background_count=int(data.get("background_count", 80)),
    )
