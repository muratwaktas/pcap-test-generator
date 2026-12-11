"""Registered synthetic traffic scenario builders."""

from __future__ import annotations

import hashlib
import random
from collections.abc import Callable, Iterator

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw

from pcap_test_generator.models import ScenarioRunConfig, ScenarioSpec

ScenarioBuilder = Callable[
    [int, random.Random, float, ScenarioRunConfig],
    Iterator[Packet],
]

SCENARIO_REGISTRY: dict[str, tuple[ScenarioSpec, ScenarioBuilder]] = {}


def _register(
    name: str,
    description: str,
    category: str,
    default_count: int,
    enabled_by_default: bool = True,
    mitre_id: str | None = None,
    mitre_tactic: str | None = None,
) -> Callable[[ScenarioBuilder], ScenarioBuilder]:
    """Decorator to register a scenario builder with its metadata."""

    def decorator(fn: ScenarioBuilder) -> ScenarioBuilder:
        SCENARIO_REGISTRY[name] = (
            ScenarioSpec(
                name=name,
                description=description,
                category=category,
                default_count=default_count,
                enabled_by_default=enabled_by_default,
                mitre_id=mitre_id,
                mitre_tactic=mitre_tactic,
            ),
            fn,
        )
        return fn

    return decorator


def _mac_for_ip(ip_addr: str) -> str:
    """Return a deterministic locally administered unicast MAC for an IP string."""
    digest = hashlib.blake2b(ip_addr.encode("utf-8"), digest_size=6).digest()
    first_octet = (digest[0] & 0xFC) | 0x02  # unicast, locally administered
    octets = [first_octet, *digest[1:6]]
    return ":".join(f"{b:02x}" for b in octets)


def _ephemeral_port(rng: random.Random) -> int:
    return rng.randint(49152, 65535)


def _stamp(pkt: Packet, timestamp: float) -> Packet:
    pkt.time = timestamp
    return pkt


def _l2_ipv4(
    src_ip: str,
    dst_ip: str,
    src_mac: str | None = None,
    dst_mac: str | None = None,
) -> Ether:
    return Ether(
        src=src_mac or _mac_for_ip(src_ip),
        dst=dst_mac or _mac_for_ip(dst_ip),
    ) / IP(src=src_ip, dst=dst_ip)


@_register(
    name="ddos_volume",
    description="High-rate TCP flood from a single IP (DDoS simulation)",
    category="dos",
    default_count=120,
    mitre_id="T1498",
    mitre_tactic="Impact",
)
def build_ddos_volume(
    count: int,
    rng: random.Random,
    start_time: float,
    cfg: ScenarioRunConfig,
) -> Iterator[Packet]:
    src = cfg.src_ip or "192.168.1.100"
    dst = cfg.dst_ip or "8.8.8.8"
    dport = cfg.dport or 80
    interval = float(cfg.params.get("interval", 0.004))

    for i in range(count):
        pkt = (
            _l2_ipv4(src, dst)
            / TCP(sport=_ephemeral_port(rng), dport=dport, flags="PA", seq=1000 + i)
            / Raw(b"GET / HTTP/1.1\r\nHost: target.local\r\n\r\n")
        )
        yield _stamp(pkt, start_time + i * interval)


@_register(
    name="port_scan",
    description="Single source probing many unique destination TCP ports",
    category="recon",
    default_count=25,
    mitre_id="T1046",
    mitre_tactic="Discovery",
)
def build_port_scan(
    count: int,
    rng: random.Random,
    start_time: float,
    cfg: ScenarioRunConfig,
) -> Iterator[Packet]:
    src = cfg.src_ip or "10.0.0.5"
    dst = cfg.dst_ip or "192.168.1.1"
    start_port = int(cfg.params.get("start_port", 1))
    interval = float(cfg.params.get("interval", 0.02))

    for i in range(count):
        port = ((start_port + i - 1) % 65535) + 1
        pkt = _l2_ipv4(src, dst) / TCP(
            sport=_ephemeral_port(rng),
            dport=port,
            flags="S",
            seq=rng.randint(1000, 999999),
        )
        yield _stamp(pkt, start_time + i * interval)


@_register(
    name="syn_flood",
    description="High volume of TCP SYN packets without handshake completion",
    category="dos",
    default_count=80,
    mitre_id="T1499.001",
    mitre_tactic="Impact",
)
def build_syn_flood(
    count: int,
    rng: random.Random,
    start_time: float,
    cfg: ScenarioRunConfig,
) -> Iterator[Packet]:
    src = cfg.src_ip or "192.168.1.50"
    dst = cfg.dst_ip or "192.168.1.1"
    dport = cfg.dport or 80
    interval = float(cfg.params.get("interval", 0.005))

    for i in range(count):
        pkt = _l2_ipv4(src, dst) / TCP(
            sport=_ephemeral_port(rng),
            dport=dport,
            flags="S",
            seq=rng.randint(10000, 2_000_000_000),
        )
        yield _stamp(pkt, start_time + i * interval)


@_register(
    name="ssh_bruteforce",
    description="Repeated TCP connection attempts to SSH (22) or RDP (3389)",
    category="credential_access",
    default_count=25,
    mitre_id="T1110.001",
    mitre_tactic="Credential Access",
)
def build_ssh_bruteforce(
    count: int,
    rng: random.Random,
    start_time: float,
    cfg: ScenarioRunConfig,
) -> Iterator[Packet]:
    src = cfg.src_ip or "172.16.0.22"
    dst = cfg.dst_ip or "192.168.1.1"
    dport = cfg.dport or 22
    interval = float(cfg.params.get("interval", 0.15))

    for i in range(count):
        pkt = _l2_ipv4(src, dst) / TCP(
            sport=_ephemeral_port(rng),
            dport=dport,
            flags="S",
            seq=2000 + i,
        )
        yield _stamp(pkt, start_time + i * interval)


@_register(
    name="icmp_flood",
    description="High-rate ICMP Echo Request flood / ping sweep",
    category="dos",
    default_count=40,
    mitre_id="T1498.001",
    mitre_tactic="Impact",
)
def build_icmp_flood(
    count: int,
    rng: random.Random,
    start_time: float,
    cfg: ScenarioRunConfig,
) -> Iterator[Packet]:
    src = cfg.src_ip or "10.10.10.10"
    dst = cfg.dst_ip or "192.168.1.1"
    interval = float(cfg.params.get("interval", 0.01))

    for i in range(count):
        pkt = _l2_ipv4(src, dst) / ICMP(type=8, code=0, id=0x1337, seq=i + 1) / Raw(b"PING" * 8)
        yield _stamp(pkt, start_time + i * interval)


@_register(
    name="dns_tunnel",
    description="High-volume DNS queries with long encoded subdomain labels",
    category="exfiltration",
    default_count=50,
    mitre_id="T1071.004",
    mitre_tactic="Command and Control",
)
def build_dns_tunnel(
    count: int,
    rng: random.Random,
    start_time: float,
    cfg: ScenarioRunConfig,
) -> Iterator[Packet]:
    src = cfg.src_ip or "192.168.1.200"
    dst = cfg.dst_ip or "8.8.8.8"
    dport = cfg.dport or 53
    base_domain = str(cfg.params.get("domain", "tunnel.example.com"))
    interval = float(cfg.params.get("interval", 0.03))
    hex_chars = "0123456789abcdef"

    for i in range(count):
        encoded_chunk = "".join(rng.choice(hex_chars) for _ in range(36))
        qname = f"{encoded_chunk}.{i}.{base_domain}"
        pkt = (
            _l2_ipv4(src, dst)
            / UDP(sport=_ephemeral_port(rng), dport=dport)
            / DNS(id=rng.randint(1, 65535), rd=1, qd=DNSQR(qname=qname, qtype="TXT"))
        )
        yield _stamp(pkt, start_time + i * interval)


@_register(
    name="risky_ports",
    description="Traffic targeting legacy or insecure ports (Telnet 23, FTP 21, SMB 445)",
    category="policy",
    default_count=20,
    mitre_id="T1021.002",
    mitre_tactic="Lateral Movement",
)
def build_risky_ports(
    count: int,
    rng: random.Random,
    start_time: float,
    cfg: ScenarioRunConfig,
) -> Iterator[Packet]:
    src = cfg.src_ip or "192.168.1.15"
    dst = cfg.dst_ip or "192.168.1.1"
    dport = cfg.dport or 23
    interval = float(cfg.params.get("interval", 0.08))

    for i in range(count):
        pkt = (
            _l2_ipv4(src, dst)
            / TCP(sport=_ephemeral_port(rng), dport=dport, flags="PA", seq=500 + i)
            / Raw(b"USER admin\r\n")
        )
        yield _stamp(pkt, start_time + i * interval)


@_register(
    name="large_packets",
    description="Oversized packets (>1500 bytes) simulating data exfiltration",
    category="exfiltration",
    default_count=8,
    mitre_id="T1048",
    mitre_tactic="Exfiltration",
)
def build_large_packets(
    count: int,
    rng: random.Random,
    start_time: float,
    cfg: ScenarioRunConfig,
) -> Iterator[Packet]:
    src = cfg.src_ip or "192.168.1.5"
    dst = cfg.dst_ip or "8.8.8.8"
    dport = cfg.dport or 443
    payload_size = int(cfg.params.get("payload_size", 1600))
    interval = float(cfg.params.get("interval", 0.1))
    payload = b"X" * payload_size

    for i in range(count):
        pkt = _l2_ipv4(src, dst) / UDP(sport=_ephemeral_port(rng), dport=dport) / Raw(payload)
        yield _stamp(pkt, start_time + i * interval)


@_register(
    name="udp_spike",
    description="High-rate UDP traffic burst to a single service port",
    category="dos",
    default_count=120,
    mitre_id="T1498.001",
    mitre_tactic="Impact",
)
def build_udp_spike(
    count: int,
    rng: random.Random,
    start_time: float,
    cfg: ScenarioRunConfig,
) -> Iterator[Packet]:
    src = cfg.src_ip or "192.168.1.77"
    dst = cfg.dst_ip or "192.168.1.1"
    dport = cfg.dport or 1234
    interval = float(cfg.params.get("interval", 0.005))

    for i in range(count):
        pkt = (
            _l2_ipv4(src, dst)
            / UDP(sport=_ephemeral_port(rng), dport=dport)
            / Raw(f"UDP_STORM_{i:04d}".encode())
        )
        yield _stamp(pkt, start_time + i * interval)


@_register(
    name="botnet_distributed",
    description="Many unique RFC 5737 source IPs targeting the same destination service",
    category="dos",
    default_count=65,
    mitre_id="T1498.002",
    mitre_tactic="Impact",
)
def build_botnet_distributed(
    count: int,
    rng: random.Random,
    start_time: float,
    cfg: ScenarioRunConfig,
) -> Iterator[Packet]:
    dst = cfg.dst_ip or "192.168.1.1"
    dport = cfg.dport or 80
    interval = float(cfg.params.get("interval", 0.02))

    for i in range(count):
        third = 113 if i < 250 else 114
        fourth = (i % 250) + 1
        src = f"203.0.{third}.{fourth}"
        pkt = _l2_ipv4(src, dst) / TCP(
            sport=_ephemeral_port(rng),
            dport=dport,
            flags="S",
            seq=rng.randint(1000, 999999),
        )
        yield _stamp(pkt, start_time + i * interval)


@_register(
    name="baseline_normal",
    description="Benign baseline traffic (TCP 3-way handshakes, HTTP, normal DNS)",
    category="baseline",
    default_count=40,
    enabled_by_default=False,
)
def build_baseline_normal(
    count: int,
    rng: random.Random,
    start_time: float,
    cfg: ScenarioRunConfig,
) -> Iterator[Packet]:
    clients = (
        [cfg.src_ip]
        if cfg.src_ip
        else [f"192.168.1.{last}" for last in range(30, 35)]
    )
    web_srv = cfg.dst_ip or "93.184.216.34"
    dns_srv = "8.8.8.8"
    domains = ["example.com", "docs.python.org", "wikipedia.org", "cloudflare.com"]
    step_scale = float(cfg.params.get("step_scale", 1.0))
    emitted = 0
    t = start_time

    while emitted < count:
        client = rng.choice(clients)
        # 1. Normal DNS query + response
        domain = rng.choice(domains)
        dns_sport = _ephemeral_port(rng)
        txid = rng.randint(1, 65535)
        if emitted < count:
            q_pkt = (
                _l2_ipv4(client, dns_srv)
                / UDP(sport=dns_sport, dport=53)
                / DNS(id=txid, rd=1, qd=DNSQR(qname=domain))
            )
            yield _stamp(q_pkt, t)
            emitted += 1
            t += 0.02 * step_scale
        if emitted < count:
            r_pkt = (
                _l2_ipv4(dns_srv, client)
                / UDP(sport=53, dport=dns_sport)
                / DNS(
                    id=txid,
                    qr=1,
                    aa=1,
                    qd=DNSQR(qname=domain),
                    an=DNSRR(rrname=domain, ttl=300, rdata=web_srv),
                )
            )
            yield _stamp(r_pkt, t)
            emitted += 1
            t += 0.05 * step_scale

        # 2. Normal TCP 3-way handshake + HTTP GET + FIN
        sport = _ephemeral_port(rng)
        c_seq = rng.randint(1000, 50000)
        s_seq = rng.randint(1000, 50000)
        steps = [
            _l2_ipv4(client, web_srv) / TCP(sport=sport, dport=80, flags="S", seq=c_seq),
            _l2_ipv4(web_srv, client)
            / TCP(sport=80, dport=sport, flags="SA", seq=s_seq, ack=c_seq + 1),
            _l2_ipv4(client, web_srv)
            / TCP(sport=sport, dport=80, flags="A", seq=c_seq + 1, ack=s_seq + 1),
            _l2_ipv4(client, web_srv)
            / TCP(sport=sport, dport=80, flags="PA", seq=c_seq + 1, ack=s_seq + 1)
            / Raw(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            _l2_ipv4(client, web_srv)
            / TCP(sport=sport, dport=80, flags="FA", seq=c_seq + 49, ack=s_seq + 1),
        ]
        for step_pkt in steps:
            if emitted >= count:
                break
            yield _stamp(step_pkt, t)
            emitted += 1
            t += rng.uniform(0.03, 0.25) * step_scale


@_register(
    name="arp_spoof",
    description="Conflicting ARP replies claiming the same IP from multiple MACs",
    category="l2",
    default_count=12,
    enabled_by_default=False,
    mitre_id="T1557.002",
    mitre_tactic="Credential Access",
)
def build_arp_spoof(
    count: int,
    rng: random.Random,
    start_time: float,
    cfg: ScenarioRunConfig,
) -> Iterator[Packet]:
    gateway_ip = cfg.dst_ip or "192.168.1.1"
    victim_ip = cfg.src_ip or "192.168.1.40"
    legit_mac = _mac_for_ip(gateway_ip)
    rogue_mac = "de:ad:be:ef:ca:fe"
    victim_mac = _mac_for_ip(victim_ip)
    interval = float(cfg.params.get("interval", 0.25))

    for i in range(count):
        sender_mac = legit_mac if i % 2 == 0 else rogue_mac
        pkt = Ether(src=sender_mac, dst=victim_mac) / ARP(
            op=2,
            hwsrc=sender_mac,
            psrc=gateway_ip,
            hwdst=victim_mac,
            pdst=victim_ip,
        )
        yield _stamp(pkt, start_time + i * interval)


@_register(
    name="c2_beacon",
    description="Periodic outbound C2 beaconing with consistent inter-arrival intervals",
    category="c2",
    default_count=10,
    enabled_by_default=False,
    mitre_id="T1071.001",
    mitre_tactic="Command and Control",
)
def build_c2_beacon(
    count: int,
    rng: random.Random,
    start_time: float,
    cfg: ScenarioRunConfig,
) -> Iterator[Packet]:
    src = cfg.src_ip or "192.168.1.88"
    dst = cfg.dst_ip or "198.51.100.42"
    dport = cfg.dport or 8443
    beacon_period = float(cfg.params.get("period", 5.0))
    jitter = float(cfg.params.get("jitter", 0.08))
    t = start_time

    for i in range(count):
        pkt = (
            _l2_ipv4(src, dst)
            / TCP(sport=_ephemeral_port(rng), dport=dport, flags="PA", seq=9000 + i)
            / Raw(b'{"cmd":"heartbeat"}')
        )
        yield _stamp(pkt, t)
        t += beacon_period + rng.uniform(-jitter, jitter)


@_register(
    name="dns_dga",
    description="High-entropy domain name queries simulating DGA malware activity",
    category="c2",
    default_count=25,
    enabled_by_default=False,
    mitre_id="T1568.002",
    mitre_tactic="Command and Control",
)
def build_dns_dga(
    count: int,
    rng: random.Random,
    start_time: float,
    cfg: ScenarioRunConfig,
) -> Iterator[Packet]:
    src = cfg.src_ip or "192.168.1.201"
    dst = cfg.dst_ip or "8.8.8.8"
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    tlds = ["com", "net", "biz", "info", "org"]
    interval = float(cfg.params.get("interval", 0.08))

    for i in range(count):
        label = "".join(rng.choice(alphabet) for _ in range(16))
        qname = f"{label}.{rng.choice(tlds)}"
        pkt = (
            _l2_ipv4(src, dst)
            / UDP(sport=_ephemeral_port(rng), dport=53)
            / DNS(id=rng.randint(1, 65535), rd=1, qd=DNSQR(qname=qname))
        )
        yield _stamp(pkt, start_time + i * interval)


@_register(
    name="ipv6_icmp",
    description="IPv6 ICMPv6 Echo Request flood using RFC 3849 documentation prefix",
    category="dos",
    default_count=35,
    enabled_by_default=False,
    mitre_id="T1498.001",
    mitre_tactic="Impact",
)
def build_ipv6_icmp(
    count: int,
    rng: random.Random,
    start_time: float,
    cfg: ScenarioRunConfig,
) -> Iterator[Packet]:
    src = cfg.src_ip or "2001:db8::10"
    dst = cfg.dst_ip or "2001:db8::1"
    interval = float(cfg.params.get("interval", 0.01))

    for i in range(count):
        pkt = (
            Ether(src=_mac_for_ip(src), dst=_mac_for_ip(dst))
            / IPv6(src=src, dst=dst)
            / ICMPv6EchoRequest(id=0x4242, seq=i + 1, data=b"IPV6PING" * 4)
        )
        yield _stamp(pkt, start_time + i * interval)


def list_scenarios(include_optional: bool = True) -> list[ScenarioSpec]:
    """Return all registered scenarios, optionally filtered to defaults."""
    specs = [spec for spec, _ in SCENARIO_REGISTRY.values()]
    if include_optional:
        return specs
    return [s for s in specs if s.enabled_by_default]
