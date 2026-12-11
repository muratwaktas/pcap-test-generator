"""Data models for traffic generation, simulation, analysis, and benchmarking."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ScenarioSpec:
    """Metadata describing a registered synthetic traffic scenario."""

    name: str
    description: str
    category: str
    default_count: int
    enabled_by_default: bool = True
    mitre_id: str | None = None
    mitre_tactic: str | None = None


@dataclass
class ScenarioRunConfig:
    """Configuration for running a single scenario."""

    name: str
    count: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dport: int | None = None
    start_offset: float = 0.0
    evasion: str | None = None
    evasion_params: dict[str, Any] = field(default_factory=dict)
    params: dict[str, Any] = field(default_factory=dict)


@dataclass
class GeneratorConfig:
    """Configuration for a PCAP generation run."""

    output_path: Path = Path("test_traffic.pcap")
    seed: int | None = 42
    base_time: float = 1700000000.0
    interleave: bool = False
    scenarios: list[ScenarioRunConfig] = field(default_factory=list)
    split_dir: Path | None = None
    ground_truth_path: Path | None = None
    topology_name_or_path: str | None = None


@dataclass
class GroundTruthEntry:
    """Labeled metadata for one generated or injected scenario block."""

    scenario_id: str
    mitre_id: str | None
    mitre_tactic: str | None
    is_malicious: bool
    start_time: float
    end_time: float
    packet_count: int
    byte_count: int
    source_ips: list[str]
    target_ips: list[str]
    target_ports: list[int]
    evasion_profile: str | None = None
    phase_name: str | None = None


@dataclass
class GroundTruthManifest:
    """Complete ground-truth labels accompanying a synthetic or hybrid PCAP."""

    pcap_path: str
    seed: int | None
    total_packets: int
    malicious_packets: int
    benign_packets: int
    storyline: str | None = None
    topology: str | None = None
    entries: list[GroundTruthEntry] = field(default_factory=list)


@dataclass
class GenerationSummary:
    """Summary returned after generating one or more PCAP files."""

    output_path: Path
    total_packets: int
    total_bytes: int
    scenario_packet_counts: dict[str, int]
    split_files: dict[str, Path] = field(default_factory=dict)
    ground_truth_path: Path | None = None
    manifest: GroundTruthManifest | None = None


@dataclass
class AnalyzerThresholds:
    """Configurable heuristic thresholds for anomaly detection."""

    ddos_traffic_ratio: float = 0.40
    ddos_min_packets: int = 100
    ddos_peak_pps: int = 100
    port_scan_unique_ports: int = 10
    syn_flood_min_syn: int = 50
    syn_flood_max_completion_ratio: float = 0.25
    bruteforce_min_attempts: int = 15
    bruteforce_ports: tuple[int, ...] = (22, 3389)
    icmp_flood_min_packets: int = 30
    dns_tunnel_min_queries: int = 40
    dns_long_label_length: int = 32
    dns_dga_entropy_threshold: float = 3.4
    dns_dga_min_queries: int = 15
    risky_ports: tuple[int, ...] = (21, 23, 445, 3389)
    risky_port_min_packets: int = 10
    large_packet_mtu: int = 1500
    large_packet_min_count: int = 5
    udp_spike_ratio: float = 0.70
    udp_spike_burst_pps: int = 80
    botnet_min_unique_sources: int = 50
    botnet_max_avg_pkts_per_src: float = 2.0
    beacon_min_intervals: int = 5
    beacon_max_cv: float = 0.15
    fragment_min_count: int = 10


@dataclass
class AnomalyFinding:
    """Represents a single detected network anomaly."""

    scenario_id: str
    name: str
    severity: str
    description: str
    source_ip: str | None = None
    target: str | None = None
    mitre_id: str | None = None
    first_seen: float | None = None
    last_seen: float | None = None
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class FlowSummary:
    """Aggregated 5-tuple network flow statistics."""

    src_ip: str
    dst_ip: str
    sport: int | None
    dport: int | None
    protocol: str
    packets: int
    bytes_total: int


@dataclass
class AnalysisReport:
    """Complete statistical and anomaly detection report for a PCAP file."""

    pcap_path: str
    total_packets: int
    total_bytes: int
    duration_seconds: float
    avg_pps: float
    peak_pps: int
    protocol_counts: dict[str, int]
    top_src_ips: list[tuple[str, int]]
    top_dst_ips: list[tuple[str, int]]
    top_dst_ports: list[tuple[int, int]]
    top_flows: list[FlowSummary]
    findings: list[AnomalyFinding]


@dataclass
class ScenarioBenchmarkDetail:
    """Per-scenario outcome in a detection benchmark run."""

    scenario_id: str
    evasion_profile: str | None
    expected: bool
    detected: bool
    outcome: str  # TP, FN, FP
    detection_latency_sec: float | None = None


@dataclass
class BenchmarkResult:
    """Precision/Recall/F1 and evasion resilience benchmark metrics."""

    source_type: str  # "internal_analyzer" or "suricata_eve"
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    f1_score: float
    evasion_resilience_score: float
    details: list[ScenarioBenchmarkDetail] = field(default_factory=list)


@dataclass
class StorylinePhase:
    """Single stage in a multi-stage kill-chain storyline."""

    phase_name: str
    scenario: ScenarioRunConfig
    delay_seconds: float


@dataclass(frozen=True)
class StorylineSpec:
    """Registered multi-stage attack storyline definition."""

    name: str
    description: str
    phases: tuple[StorylinePhase, ...]
    include_background: bool = True
    background_count: int = 80


@dataclass
class CtfQuestion:
    """Single automated SOC investigation question and expected answer."""

    question_id: str
    prompt: str
    expected_answer: str
    hint: str = ""


@dataclass
class CtfKitSummary:
    """Outputs generated for a Blue Team / SOC CTF challenge kit."""

    output_dir: Path
    pcap_path: Path
    ground_truth_path: Path
    challenge_md_path: Path
    answer_key_path: Path
    questions: list[CtfQuestion]
