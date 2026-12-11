"""Operations on existing PCAP files: anonymization (sanitize) and surgical attack injection."""

from __future__ import annotations

import hashlib
import heapq
import ipaddress
import random
from collections.abc import Iterator
from pathlib import Path

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw
from scapy.utils import PcapReader, PcapWriter

from pcap_test_generator.generator import (
    _build_scenario_stream,
    _EntryAccumulator,
    _validate_runs,
    save_ground_truth,
)
from pcap_test_generator.models import (
    GenerationSummary,
    GroundTruthEntry,
    GroundTruthManifest,
    ScenarioRunConfig,
)
from pcap_test_generator.topology import TopologySimulator, load_topology


class _PacketAnonymizer:
    """Deterministic IPv4, IPv6, MAC, and optional L7 payload anonymizer."""

    def __init__(self, seed: int = 42, scrub_payload: bool = False) -> None:
        self.seed = seed
        self.scrub_payload = scrub_payload
        self._ip4_map: dict[str, str] = {}
        self._ip6_map: dict[str, str] = {}
        self._mac_map: dict[str, str] = {}
        self._priv_idx = 1
        self._pub_idx = 1

    def _hash_bytes(self, value: str) -> bytes:
        return hashlib.blake2b(f"{self.seed}:{value}".encode(), digest_size=8).digest()

    def map_ipv4(self, ip_str: str) -> str:
        if ip_str in self._ip4_map:
            return self._ip4_map[ip_str]
        try:
            addr = ipaddress.IPv4Address(ip_str)
            is_private = addr.is_private
        except ValueError:
            is_private = False

        if is_private:
            idx = self._priv_idx
            self._priv_idx += 1
            b2 = (idx >> 16) & 0xFF
            b3 = (idx >> 8) & 0xFF
            b4 = (idx & 0xFF) or 1
            mapped = f"10.{b2}.{b3}.{b4}"
        else:
            idx = self._pub_idx
            self._pub_idx += 1
            prefix = "203.0.113" if idx <= 254 else "198.51.100"
            mapped = f"{prefix}.{(idx % 254) + 1}"

        self._ip4_map[ip_str] = mapped
        return mapped

    def map_ipv6(self, ip_str: str) -> str:
        if ip_str in self._ip6_map:
            return self._ip6_map[ip_str]
        digest = self._hash_bytes(ip_str)
        mapped = f"2001:db8::{digest[0]:02x}{digest[1]:02x}:{digest[2]:02x}{digest[3]:02x}"
        self._ip6_map[ip_str] = mapped
        return mapped

    def map_mac(self, mac_str: str) -> str:
        norm = mac_str.lower()
        if norm in {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}:
            return norm
        if norm in self._mac_map:
            return self._mac_map[norm]
        digest = self._hash_bytes(norm)
        first = (digest[0] & 0xFC) | 0x02
        mapped = ":".join(f"{b:02x}" for b in (first, *digest[1:6]))
        self._mac_map[norm] = mapped
        return mapped

    def transform(self, pkt: Packet) -> Packet:
        if Ether in pkt:
            pkt[Ether].src = self.map_mac(str(pkt[Ether].src))
            pkt[Ether].dst = self.map_mac(str(pkt[Ether].dst))

        if ARP in pkt:
            pkt[ARP].hwsrc = self.map_mac(str(pkt[ARP].hwsrc))
            pkt[ARP].hwdst = self.map_mac(str(pkt[ARP].hwdst))
            if str(pkt[ARP].psrc) != "0.0.0.0":
                pkt[ARP].psrc = self.map_ipv4(str(pkt[ARP].psrc))
            if str(pkt[ARP].pdst) != "0.0.0.0":
                pkt[ARP].pdst = self.map_ipv4(str(pkt[ARP].pdst))

        if IP in pkt:
            pkt[IP].src = self.map_ipv4(str(pkt[IP].src))
            pkt[IP].dst = self.map_ipv4(str(pkt[IP].dst))
            del pkt[IP].chksum
            del pkt[IP].len
        elif IPv6 in pkt:
            pkt[IPv6].src = self.map_ipv6(str(pkt[IPv6].src))
            pkt[IPv6].dst = self.map_ipv6(str(pkt[IPv6].dst))

        if self.scrub_payload and Raw in pkt:
            raw_len = len(pkt[Raw].load)
            pkt[Raw].load = b"X" * raw_len

        if TCP in pkt:
            del pkt[TCP].chksum
        if UDP in pkt:
            del pkt[UDP].chksum
            del pkt[UDP].len

        return pkt


def sanitize_pcap(
    input_path: str | Path,
    output_path: str | Path,
    *,
    seed: int = 42,
    scrub_payload: bool = False,
) -> dict[str, int]:
    """Stream-anonymize IPs, MACs, and optionally payloads in an existing PCAP."""
    in_path = Path(input_path)
    if not in_path.exists():
        raise FileNotFoundError(f"Input PCAP not found: {in_path}")

    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    anonymizer = _PacketAnonymizer(seed=seed, scrub_payload=scrub_payload)
    packet_count = 0

    writer = PcapWriter(str(out_path), append=False, sync=False)
    try:
        with PcapReader(str(in_path)) as reader:
            for pkt in reader:
                writer.write(anonymizer.transform(pkt))
                packet_count += 1
    finally:
        writer.close()

    return {
        "packets": packet_count,
        "anonymized_ipv4": len(anonymizer._ip4_map),
        "anonymized_ipv6": len(anonymizer._ip6_map),
        "anonymized_macs": len(anonymizer._mac_map),
    }


def _inspect_pcap_start_time(pcap_path: Path) -> float:
    with PcapReader(str(pcap_path)) as reader:
        for pkt in reader:
            ts = float(getattr(pkt, "time", 0.0) or 0.0)
            if ts > 0.0:
                return ts
    return 1700000000.0


def inject_into_pcap(
    background_pcap: str | Path,
    output_path: str | Path,
    runs: list[ScenarioRunConfig],
    *,
    seed: int | None = 42,
    offset_seconds: float = 2.0,
    topology: str | None = None,
    ground_truth_path: str | Path | None = None,
) -> GenerationSummary:
    """Surgically inject time-aligned synthetic attack scenarios into a real background PCAP."""
    bg_path = Path(background_pcap)
    if not bg_path.exists():
        raise FileNotFoundError(f"Background PCAP not found: {bg_path}")

    validated_runs = _validate_runs(runs)
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    bg_start = _inspect_pcap_start_time(bg_path)
    topo_sim = TopologySimulator(load_topology(topology)) if topology else None

    bg_packets = 0
    bg_bytes = 0
    bg_min_t: float | None = None
    bg_max_t: float | None = None
    bg_srcs: set[str] = set()
    bg_dsts: set[str] = set()

    accumulators = [_EntryAccumulator(run) for run in validated_runs]

    def _bg_stream() -> Iterator[tuple[float, int, int, Packet]]:
        with PcapReader(str(bg_path)) as reader:
            for idx, pkt in enumerate(reader):
                ts = float(getattr(pkt, "time", 0.0) or bg_start)
                yield (ts, 0, idx, pkt)

    tagged_streams: list[Iterator[tuple[float, int, int, Packet]]] = [_bg_stream()]
    for run_idx, run in enumerate(validated_runs, start=1):
        run_rng = random.Random(None if seed is None else (seed * 1009 + run_idx))
        stream = _build_scenario_stream(
            run, run_rng, bg_start + offset_seconds + run.start_offset, topo_sim
        )

        def _tagged(
            s: Iterator[Packet],
            stream_id: int,
        ) -> Iterator[tuple[float, int, int, Packet]]:
            for pkt_idx, pkt in enumerate(s):
                yield (float(pkt.time), stream_id, pkt_idx, pkt)

        tagged_streams.append(_tagged(stream, run_idx))

    total_packets = 0
    writer = PcapWriter(str(out_path), append=False, sync=False)
    try:
        for ts, stream_id, _, pkt in heapq.merge(*tagged_streams, key=lambda item: item[:3]):
            writer.write(pkt)
            total_packets += 1
            if stream_id == 0:
                bg_packets += 1
                bg_bytes += len(pkt)
                if bg_min_t is None or ts < bg_min_t:
                    bg_min_t = ts
                if bg_max_t is None or ts > bg_max_t:
                    bg_max_t = ts
                if IP in pkt:
                    bg_srcs.add(str(pkt[IP].src))
                    bg_dsts.add(str(pkt[IP].dst))
            else:
                accumulators[stream_id - 1].observe(pkt)
    finally:
        writer.close()

    entries = [
        GroundTruthEntry(
            scenario_id="background_capture",
            mitre_id=None,
            mitre_tactic=None,
            is_malicious=False,
            start_time=round(bg_min_t or bg_start, 6),
            end_time=round(bg_max_t or bg_start, 6),
            packet_count=bg_packets,
            byte_count=bg_bytes,
            source_ips=sorted(bg_srcs),
            target_ips=sorted(bg_dsts),
            target_ports=[],
        ),
        *[acc.to_entry() for acc in accumulators],
    ]

    scenario_counts = {acc.scenario_id: acc.packet_count for acc in accumulators}
    malicious_packets = sum(acc.packet_count for acc in accumulators if acc.is_malicious)
    manifest = GroundTruthManifest(
        pcap_path=str(out_path),
        seed=seed,
        total_packets=total_packets,
        malicious_packets=malicious_packets,
        benign_packets=total_packets - malicious_packets,
        topology=topology,
        entries=entries,
    )

    saved_gt: Path | None = None
    if ground_truth_path is not None:
        saved_gt = save_ground_truth(manifest, ground_truth_path)

    total_bytes = out_path.stat().st_size if out_path.exists() else 0
    return GenerationSummary(
        output_path=out_path,
        total_packets=total_packets,
        total_bytes=total_bytes,
        scenario_packet_counts=scenario_counts,
        ground_truth_path=saved_gt,
        manifest=manifest,
    )
