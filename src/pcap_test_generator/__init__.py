"""PCAP Test Generator, Digital Twin Simulator, Evasion Lab & Streaming Analyzer."""

from pcap_test_generator.analyzer import analyze_pcap
from pcap_test_generator.benchmark import (
    benchmark_report,
    benchmark_suricata_eve,
    format_benchmark,
)
from pcap_test_generator.ctf import generate_ctf_kit, verify_ctf_answers
from pcap_test_generator.evasion import EVASION_PROFILES, apply_evasion, list_evasion_profiles
from pcap_test_generator.generator import (
    generate_pcap,
    load_config,
    load_ground_truth,
    save_ground_truth,
)
from pcap_test_generator.models import (
    AnalysisReport,
    AnalyzerThresholds,
    AnomalyFinding,
    BenchmarkResult,
    CtfKitSummary,
    CtfQuestion,
    FlowSummary,
    GenerationSummary,
    GeneratorConfig,
    GroundTruthEntry,
    GroundTruthManifest,
    ScenarioBenchmarkDetail,
    ScenarioRunConfig,
    ScenarioSpec,
    StorylinePhase,
    StorylineSpec,
)
from pcap_test_generator.pcap_ops import inject_into_pcap, sanitize_pcap
from pcap_test_generator.rules_exporter import export_rules
from pcap_test_generator.scenarios import SCENARIO_REGISTRY, list_scenarios
from pcap_test_generator.storylines import (
    STORYLINE_REGISTRY,
    build_storyline_config,
    list_storylines,
)
from pcap_test_generator.topology import (
    NetworkTopology,
    TopologySimulator,
    default_corp_topology,
    load_topology,
)

__all__ = [
    "AnalysisReport",
    "AnalyzerThresholds",
    "AnomalyFinding",
    "BenchmarkResult",
    "CtfKitSummary",
    "CtfQuestion",
    "EVASION_PROFILES",
    "FlowSummary",
    "GenerationSummary",
    "GeneratorConfig",
    "GroundTruthEntry",
    "GroundTruthManifest",
    "NetworkTopology",
    "SCENARIO_REGISTRY",
    "STORYLINE_REGISTRY",
    "ScenarioBenchmarkDetail",
    "ScenarioRunConfig",
    "ScenarioSpec",
    "StorylinePhase",
    "StorylineSpec",
    "TopologySimulator",
    "analyze_pcap",
    "apply_evasion",
    "benchmark_report",
    "benchmark_suricata_eve",
    "build_storyline_config",
    "default_corp_topology",
    "export_rules",
    "format_benchmark",
    "generate_ctf_kit",
    "generate_pcap",
    "inject_into_pcap",
    "list_evasion_profiles",
    "list_scenarios",
    "list_storylines",
    "load_config",
    "load_ground_truth",
    "load_topology",
    "sanitize_pcap",
    "save_ground_truth",
    "verify_ctf_answers",
]

__version__ = "1.0.0"
