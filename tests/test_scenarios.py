"""Tests for registered scenario builders."""

from __future__ import annotations

import random

from scapy.layers.l2 import Ether

from pcap_test_generator.models import ScenarioRunConfig
from pcap_test_generator.scenarios import SCENARIO_REGISTRY, list_scenarios


def test_default_and_optional_scenarios_registered() -> None:
    all_specs = list_scenarios(include_optional=True)
    default_specs = list_scenarios(include_optional=False)

    assert len(default_specs) == 10
    assert len(all_specs) == 15


def test_every_scenario_emits_expected_count_and_ether_frames() -> None:
    for name, (spec, builder) in SCENARIO_REGISTRY.items():
        rng = random.Random(123)
        cfg = ScenarioRunConfig(name=name)
        packets = list(builder(spec.default_count, rng, 1700000000.0, cfg))

        assert len(packets) == spec.default_count, f"Scenario {name} count mismatch"
        assert all(Ether in pkt for pkt in packets), f"Scenario {name} missing Ether layer"

        times = [float(pkt.time) for pkt in packets]
        assert times == sorted(times), f"Scenario {name} timestamps not monotonic"


def test_scenario_generation_is_deterministic_with_seed() -> None:
    spec, builder = SCENARIO_REGISTRY["dns_dga"]
    cfg = ScenarioRunConfig(name="dns_dga")

    pkts_a = [bytes(p) for p in builder(10, random.Random(99), 1700000000.0, cfg)]
    pkts_b = [bytes(p) for p in builder(10, random.Random(99), 1700000000.0, cfg)]

    assert pkts_a == pkts_b
