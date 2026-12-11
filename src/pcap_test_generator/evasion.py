"""Adversarial evasion and packet mutation engine for IDS resilience testing."""

from __future__ import annotations

import random
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from scapy.layers.inet import IP, TCP, UDP, fragment
from scapy.layers.l2 import Ether
from scapy.packet import Packet

from pcap_test_generator.scenarios import _mac_for_ip


@dataclass(frozen=True)
class EvasionProfileSpec:
    """Metadata describing an adversarial evasion profile."""

    name: str
    description: str


EVASION_PROFILES: dict[str, EvasionProfileSpec] = {
    "low_and_slow": EvasionProfileSpec(
        name="low_and_slow",
        description="Stretches inter-arrival timings (20x) to stay beneath PPS rate thresholds.",
    ),
    "decoy_storm": EvasionProfileSpec(
        name="decoy_storm",
        description="Injects Nmap-style decoy source IPs alongside real attacker packets.",
    ),
    "jitter_c2": EvasionProfileSpec(
        name="jitter_c2",
        description="Adds strong timing jitter and rotates ports to mask periodic beaconing.",
    ),
    "fragmentation": EvasionProfileSpec(
        name="fragmentation",
        description="Splits IPv4 packets into small fragments (24B) to evade stateless rules.",
    ),
    "ttl_manipulation": EvasionProfileSpec(
        name="ttl_manipulation",
        description="Randomizes IP TTL values per packet to evade hop/OS fingerprinting.",
    ),
}


def list_evasion_profiles() -> list[EvasionProfileSpec]:
    """Return all registered evasion profiles."""
    return list(EVASION_PROFILES.values())


def _clear_l3_l4_checksums(pkt: Packet) -> Packet:
    if IP in pkt:
        del pkt[IP].chksum
        del pkt[IP].len
    if TCP in pkt:
        del pkt[TCP].chksum
    if UDP in pkt:
        del pkt[UDP].chksum
        del pkt[UDP].len
    return pkt


def apply_evasion(
    packets: Iterator[Packet],
    profile: str,
    rng: random.Random,
    params: dict[str, Any] | None = None,
) -> Iterator[Packet]:
    """Transform a packet iterator using the named adversarial evasion profile."""
    if profile not in EVASION_PROFILES:
        available = ", ".join(sorted(EVASION_PROFILES))
        raise ValueError(f"Unknown evasion profile '{profile}'. Available: {available}")

    opts = params or {}

    if profile == "low_and_slow":
        multiplier = float(opts.get("time_multiplier", 20.0))
        first_time: float | None = None
        for pkt in packets:
            ts = float(pkt.time)
            if first_time is None:
                first_time = ts
            pkt.time = first_time + (ts - first_time) * multiplier
            yield pkt
        return

    if profile == "decoy_storm":
        decoy_count = int(opts.get("decoy_count", 4))
        decoy_pool = [f"198.51.100.{10 + i}" for i in range(max(1, decoy_count))]
        for pkt in packets:
            ts = float(pkt.time)
            if IP in pkt:
                for idx, decoy_ip in enumerate(decoy_pool):
                    decoy_pkt = pkt.copy()
                    decoy_pkt[IP].src = decoy_ip
                    if Ether in decoy_pkt:
                        decoy_pkt[Ether].src = _mac_for_ip(decoy_ip)
                    _clear_l3_l4_checksums(decoy_pkt)
                    decoy_pkt.time = ts + (idx * 0.0005)
                    yield decoy_pkt
            pkt.time = ts + len(decoy_pool) * 0.0005
            yield pkt
        return

    if profile == "jitter_c2":
        jitter_max = float(opts.get("jitter_seconds", 2.0))
        port_pool = list(opts.get("port_pool", [443, 8443, 8080, 9443]))
        last_ts: float | None = None
        for pkt in packets:
            ts = float(pkt.time) + rng.uniform(0.0, jitter_max)
            if last_ts is not None and ts <= last_ts:
                ts = last_ts + 0.05
            last_ts = ts
            pkt.time = ts
            if TCP in pkt and port_pool:
                pkt[TCP].dport = rng.choice(port_pool)
                _clear_l3_l4_checksums(pkt)
            elif UDP in pkt and port_pool:
                pkt[UDP].dport = rng.choice(port_pool)
                _clear_l3_l4_checksums(pkt)
            yield pkt
        return

    if profile == "fragmentation":
        fragsize = int(opts.get("fragsize", 24))
        for pkt in packets:
            ts = float(pkt.time)
            if IP in pkt:
                eth_src = pkt[Ether].src if Ether in pkt else _mac_for_ip(pkt[IP].src)
                eth_dst = pkt[Ether].dst if Ether in pkt else _mac_for_ip(pkt[IP].dst)
                ip_pkt = pkt[IP].copy()
                _clear_l3_l4_checksums(ip_pkt)
                frags = fragment(ip_pkt, fragsize=fragsize)
                for idx, frag in enumerate(frags):
                    wrapped = Ether(src=eth_src, dst=eth_dst) / frag
                    wrapped.time = ts + idx * 0.0002
                    yield wrapped
            else:
                yield pkt
        return

    if profile == "ttl_manipulation":
        min_ttl = int(opts.get("min_ttl", 12))
        max_ttl = int(opts.get("max_ttl", 250))
        for pkt in packets:
            if IP in pkt:
                pkt[IP].ttl = rng.randint(min_ttl, max_ttl)
                _clear_l3_l4_checksums(pkt)
            yield pkt
