"""Digital Twin network topology simulator (zones, hop TTLs, NAT, gateway MACs)."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Packet


@dataclass(frozen=True)
class ZoneConfig:
    """Network zone definition with CIDR prefixes and hop distance."""

    name: str
    cidrs: tuple[str, ...]
    gateway_mac: str
    base_ttl: int = 64
    hops_to_core: int = 1


@dataclass
class NetworkTopology:
    """Digital twin corporate topology for realistic L2/L3 transformations."""

    name: str
    nat_public_ip: str = "198.51.100.10"
    nat_enabled: bool = True
    zones: list[ZoneConfig] = field(default_factory=list)


def default_corp_topology() -> NetworkTopology:
    """Built-in enterprise network digital twin (LAN + DMZ + Perimeter NAT + Internet)."""
    return NetworkTopology(
        name="corp_default",
        nat_public_ip="198.51.100.10",
        nat_enabled=True,
        zones=[
            ZoneConfig(
                name="corp_lan",
                cidrs=("192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"),
                gateway_mac="02:00:00:fe:00:01",
                base_ttl=64,
                hops_to_core=1,
            ),
            ZoneConfig(
                name="dmz",
                cidrs=("198.18.0.0/15",),
                gateway_mac="02:00:00:fe:00:02",
                base_ttl=64,
                hops_to_core=1,
            ),
            ZoneConfig(
                name="external",
                cidrs=("0.0.0.0/0", "::/0"),
                gateway_mac="02:00:00:fe:ff:ff",
                base_ttl=58,
                hops_to_core=4,
            ),
        ],
    )


def load_topology(name_or_path: str) -> NetworkTopology:
    """Load a built-in topology preset or YAML/JSON topology definition."""
    if name_or_path == "corp_default":
        return default_corp_topology()

    path = Path(name_or_path)
    if not path.exists():
        raise FileNotFoundError(
            f"Topology '{name_or_path}' not found (use 'corp_default' or a YAML/JSON path)."
        )

    raw_text = path.read_text(encoding="utf-8")
    data: Any = (
        json.loads(raw_text) if path.suffix.lower() == ".json" else yaml.safe_load(raw_text)
    )
    if not isinstance(data, dict):
        raise ValueError(f"Topology file {path} must define a mapping at the root.")

    zones: list[ZoneConfig] = []
    for z in data.get("zones", []):
        zones.append(
            ZoneConfig(
                name=str(z["name"]),
                cidrs=tuple(str(c) for c in z["cidrs"]),
                gateway_mac=str(z.get("gateway_mac", "02:00:00:fe:00:01")),
                base_ttl=int(z.get("base_ttl", 64)),
                hops_to_core=int(z.get("hops_to_core", 1)),
            )
        )
    if not zones:
        raise ValueError(f"Topology file {path} must define at least one zone.")

    return NetworkTopology(
        name=str(data.get("name", path.stem)),
        nat_public_ip=str(data.get("nat_public_ip", "198.51.100.10")),
        nat_enabled=bool(data.get("nat_enabled", True)),
        zones=zones,
    )


class TopologySimulator:
    """Stateful packet transformer modeling hops, TTL decay, gateway MACs, and NAT."""

    def __init__(self, topology: NetworkTopology) -> None:
        self.topology = topology
        self._compiled_zones: list[tuple[ZoneConfig, list[ipaddress._BaseNetwork]]] = [
            (zone, [ipaddress.ip_network(c, strict=False) for c in zone.cidrs])
            for zone in topology.zones
        ]
        self._nat_map: dict[tuple[str, int | None, str], int] = {}
        self._next_nat_port = 40000

    def _classify_zone(self, ip_str: str) -> ZoneConfig | None:
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return None

        for zone, networks in self._compiled_zones:
            for net in networks:
                if addr.version == net.version and addr in net:
                    return zone
        return None

    def _allocate_nat_port(self, src_ip: str, sport: int | None, proto: str) -> int:
        key = (src_ip, sport, proto)
        if key not in self._nat_map:
            self._nat_map[key] = self._next_nat_port
            self._next_nat_port = 40000 + ((self._next_nat_port - 40000 + 1) % 25000)
        return self._nat_map[key]

    def transform(self, pkt: Packet) -> Packet:
        """Apply realistic TTL, gateway MAC, and NAT translation to a packet."""
        if IP in pkt:
            src_ip = str(pkt[IP].src)
            dst_ip = str(pkt[IP].dst)
            src_zone = self._classify_zone(src_ip)
            dst_zone = self._classify_zone(dst_ip)

            if src_zone and dst_zone:
                hops = 0 if src_zone.name == dst_zone.name else (
                    src_zone.hops_to_core + dst_zone.hops_to_core
                )
                pkt[IP].ttl = max(1, src_zone.base_ttl - hops)

                if src_zone.name != dst_zone.name and Ether in pkt:
                    pkt[Ether].dst = src_zone.gateway_mac

                if (
                    self.topology.nat_enabled
                    and src_zone.name == "corp_lan"
                    and dst_zone.name == "external"
                ):
                    proto = "TCP" if TCP in pkt else ("UDP" if UDP in pkt else "OTHER")
                    orig_sport = (
                        int(pkt[TCP].sport)
                        if TCP in pkt
                        else (int(pkt[UDP].sport) if UDP in pkt else None)
                    )
                    nat_port = self._allocate_nat_port(src_ip, orig_sport, proto)
                    pkt[IP].src = self.topology.nat_public_ip
                    if TCP in pkt:
                        pkt[TCP].sport = nat_port
                        del pkt[TCP].chksum
                    elif UDP in pkt:
                        pkt[UDP].sport = nat_port
                        del pkt[UDP].chksum

                del pkt[IP].chksum
                del pkt[IP].len
        elif IPv6 in pkt:
            src_zone = self._classify_zone(str(pkt[IPv6].src))
            dst_zone = self._classify_zone(str(pkt[IPv6].dst))
            if src_zone and dst_zone:
                hops = 0 if src_zone.name == dst_zone.name else (
                    src_zone.hops_to_core + dst_zone.hops_to_core
                )
                pkt[IPv6].hlim = max(1, src_zone.base_ttl - hops)

        return pkt
