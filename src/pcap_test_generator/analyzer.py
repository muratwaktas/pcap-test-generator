"""Streaming PCAP statistics extractor and heuristic anomaly detector."""

from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP
from scapy.packet import Packet
from scapy.utils import PcapReader

from pcap_test_generator.models import (
    AnalysisReport,
    AnalyzerThresholds,
    AnomalyFinding,
    FlowSummary,
)
from pcap_test_generator.scenarios import SCENARIO_REGISTRY


def _shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _extract_qname(pkt: Packet) -> str | None:
    if DNS not in pkt or not pkt[DNS].qd or pkt[DNS].qr != 0:
        return None
    raw_qname = pkt[DNS][DNSQR].qname
    if isinstance(raw_qname, bytes):
        return raw_qname.decode("utf-8", errors="replace").rstrip(".")
    return str(raw_qname).rstrip(".")


def _mitre_for(scenario_id: str) -> str | None:
    if scenario_id in SCENARIO_REGISTRY:
        return SCENARIO_REGISTRY[scenario_id][0].mitre_id
    if scenario_id == "ip_fragmentation":
        return "T1027"
    return None


def _update_window(
    windows: dict[str, list[float]],
    key: str,
    pkt_time: float,
) -> None:
    if pkt_time <= 0.0:
        return
    if key not in windows:
        windows[key] = [pkt_time, pkt_time]
    else:
        if pkt_time < windows[key][0]:
            windows[key][0] = pkt_time
        if pkt_time > windows[key][1]:
            windows[key][1] = pkt_time


def analyze_pcap(
    pcap_path: str | Path,
    thresholds: AnalyzerThresholds | None = None,
) -> AnalysisReport:
    """Analyze a PCAP file via streaming reader and return statistics and findings."""
    path = Path(pcap_path)
    if not path.exists():
        raise FileNotFoundError(f"PCAP file not found: {path}")

    cfg = thresholds or AnalyzerThresholds()

    total_packets = 0
    total_bytes = 0
    min_time: float | None = None
    max_time: float | None = None

    protocol_counts: Counter[str] = Counter()
    src_ip_counts: Counter[str] = Counter()
    dst_ip_counts: Counter[str] = Counter()
    dst_port_counts: Counter[int] = Counter()
    flows: dict[tuple[str, str, int | None, int | None, str], list[int]] = defaultdict(
        lambda: [0, 0]
    )

    second_buckets: Counter[int] = Counter()
    ip_second_buckets: dict[str, Counter[int]] = defaultdict(Counter)
    udp_second_buckets: Counter[int] = Counter()

    ip_to_ports: dict[str, set[int]] = defaultdict(set)
    syn_counts: Counter[str] = Counter()
    handshake_completed: Counter[str] = Counter()
    bruteforce_counts: Counter[tuple[str, int]] = Counter()
    icmp_counts: Counter[tuple[str, str]] = Counter()
    dns_query_counts: Counter[str] = Counter()
    dns_long_label_counts: Counter[str] = Counter()
    dns_dga_domains: dict[str, set[str]] = defaultdict(set)
    large_packet_count = 0
    fragment_counts: Counter[str] = Counter()
    target_sources: dict[tuple[str, int | None], Counter[str]] = defaultdict(Counter)
    arp_ip_macs: dict[str, set[str]] = defaultdict(set)
    beacon_timestamps: dict[tuple[str, str, int], list[float]] = defaultdict(list)
    windows: dict[str, list[float]] = {}

    with PcapReader(str(path)) as reader:
        for pkt in reader:
            total_packets += 1
            pkt_len = len(pkt)
            total_bytes += pkt_len

            pkt_time = float(getattr(pkt, "time", 0.0) or 0.0)
            if pkt_time > 0.0:
                if min_time is None or pkt_time < min_time:
                    min_time = pkt_time
                if max_time is None or pkt_time > max_time:
                    max_time = pkt_time
                sec_bucket = int(pkt_time)
                second_buckets[sec_bucket] += 1
            else:
                sec_bucket = 0

            if ARP in pkt:
                protocol_counts["ARP"] += 1
                psrc = str(pkt[ARP].psrc)
                hwsrc = str(pkt[ARP].hwsrc).lower()
                if psrc and psrc != "0.0.0.0":
                    arp_ip_macs[psrc].add(hwsrc)
                    _update_window(windows, f"arp:{psrc}", pkt_time)
                continue

            src_ip: str | None = None
            dst_ip: str | None = None
            ip_payload_len = pkt_len

            if IP in pkt:
                src_ip = str(pkt[IP].src)
                dst_ip = str(pkt[IP].dst)
                ip_payload_len = int(pkt[IP].len or pkt_len)
                if int(pkt[IP].frag or 0) > 0 or bool(int(pkt[IP].flags) & 0x1):
                    fragment_counts[src_ip] += 1
                    _update_window(windows, f"frag:{src_ip}", pkt_time)
            elif IPv6 in pkt:
                src_ip = str(pkt[IPv6].src)
                dst_ip = str(pkt[IPv6].dst)
                ip_payload_len = int(pkt[IPv6].plen or 0) + 40
            else:
                protocol_counts["Other"] += 1
                continue

            if ip_payload_len > cfg.large_packet_mtu:
                large_packet_count += 1
                _update_window(windows, "large_packets", pkt_time)

            src_ip_counts[src_ip] += 1
            dst_ip_counts[dst_ip] += 1
            _update_window(windows, f"src:{src_ip}", pkt_time)
            if pkt_time > 0.0:
                ip_second_buckets[src_ip][sec_bucket] += 1

            if ICMP in pkt:
                protocol_counts["ICMP"] += 1
                icmp_counts[(src_ip, "ICMP")] += 1
                _update_window(windows, f"icmp:{src_ip}", pkt_time)
                flow_key = (src_ip, dst_ip, None, None, "ICMP")
                flows[flow_key][0] += 1
                flows[flow_key][1] += pkt_len
            elif ICMPv6EchoRequest in pkt or (IPv6 in pkt and pkt[IPv6].nh == 58):
                protocol_counts["ICMPv6"] += 1
                icmp_counts[(src_ip, "ICMPv6")] += 1
                _update_window(windows, f"icmpv6:{src_ip}", pkt_time)
                flow_key = (src_ip, dst_ip, None, None, "ICMPv6")
                flows[flow_key][0] += 1
                flows[flow_key][1] += pkt_len
            elif TCP in pkt:
                protocol_counts["TCP"] += 1
                sport = int(pkt[TCP].sport)
                dport = int(pkt[TCP].dport)
                flags = int(pkt[TCP].flags)
                dst_port_counts[dport] += 1
                _update_window(windows, f"port:{dport}", pkt_time)

                flow_key = (src_ip, dst_ip, sport, dport, "TCP")
                flows[flow_key][0] += 1
                flows[flow_key][1] += pkt_len

                is_syn_only = (flags & 0x12) == 0x02
                is_syn_ack = (flags & 0x12) == 0x12
                is_ack_only = (flags & 0x12) == 0x10

                if is_syn_only:
                    syn_counts[src_ip] += 1
                    ip_to_ports[src_ip].add(dport)
                    target_sources[(dst_ip, dport)][src_ip] += 1
                    _update_window(windows, f"syn:{src_ip}", pkt_time)
                    _update_window(windows, f"scan:{src_ip}", pkt_time)
                    _update_window(windows, f"target:{dst_ip}:{dport}", pkt_time)
                elif is_syn_ack:
                    handshake_completed[dst_ip] += 1
                elif is_ack_only:
                    handshake_completed[src_ip] += 1

                if dport in cfg.bruteforce_ports and is_syn_only:
                    bruteforce_counts[(src_ip, dport)] += 1
                    _update_window(windows, f"brute:{src_ip}:{dport}", pkt_time)

                if pkt_time > 0.0 and dport < 49152:
                    beacon_timestamps[(src_ip, dst_ip, dport)].append(pkt_time)
            elif UDP in pkt:
                protocol_counts["UDP"] += 1
                sport = int(pkt[UDP].sport)
                dport = int(pkt[UDP].dport)
                dst_port_counts[dport] += 1
                _update_window(windows, "udp", pkt_time)
                _update_window(windows, f"port:{dport}", pkt_time)
                if pkt_time > 0.0:
                    udp_second_buckets[sec_bucket] += 1

                flow_key = (src_ip, dst_ip, sport, dport, "UDP")
                flows[flow_key][0] += 1
                flows[flow_key][1] += pkt_len

                if dport < 49152:
                    ip_to_ports[src_ip].add(dport)
                    target_sources[(dst_ip, dport)][src_ip] += 1

                qname = _extract_qname(pkt)
                if qname:
                    dns_query_counts[src_ip] += 1
                    _update_window(windows, f"dns:{src_ip}", pkt_time)
                    labels = [lbl for lbl in qname.split(".") if lbl]
                    if labels:
                        max_lbl_len = max(len(lbl) for lbl in labels)
                        if max_lbl_len >= cfg.dns_long_label_length:
                            dns_long_label_counts[src_ip] += 1
                        elif _shannon_entropy(labels[0].lower()) >= cfg.dns_dga_entropy_threshold:
                            dns_dga_domains[src_ip].add(qname.lower())
                            _update_window(windows, f"dga:{src_ip}", pkt_time)
                elif pkt_time > 0.0 and dport < 49152:
                    beacon_timestamps[(src_ip, dst_ip, dport)].append(pkt_time)
            else:
                protocol_counts["Other"] += 1

    duration = (
        max(0.0, max_time - min_time)
        if min_time is not None and max_time is not None
        else 0.0
    )
    avg_pps = (total_packets / duration) if duration > 0 else float(total_packets)
    peak_pps = max(second_buckets.values(), default=total_packets)

    findings = _detect_anomalies(
        cfg=cfg,
        total_packets=total_packets,
        src_ip_counts=src_ip_counts,
        ip_second_buckets=ip_second_buckets,
        ip_to_ports=ip_to_ports,
        syn_counts=syn_counts,
        handshake_completed=handshake_completed,
        bruteforce_counts=bruteforce_counts,
        icmp_counts=icmp_counts,
        dns_query_counts=dns_query_counts,
        dns_long_label_counts=dns_long_label_counts,
        dns_dga_domains=dns_dga_domains,
        dst_port_counts=dst_port_counts,
        large_packet_count=large_packet_count,
        fragment_counts=fragment_counts,
        udp_count=protocol_counts.get("UDP", 0),
        udp_second_buckets=udp_second_buckets,
        target_sources=target_sources,
        arp_ip_macs=arp_ip_macs,
        beacon_timestamps=beacon_timestamps,
        windows=windows,
    )

    top_flows = [
        FlowSummary(
            src_ip=key[0],
            dst_ip=key[1],
            sport=key[2],
            dport=key[3],
            protocol=key[4],
            packets=stats[0],
            bytes_total=stats[1],
        )
        for key, stats in sorted(flows.items(), key=lambda kv: kv[1][0], reverse=True)[:10]
    ]

    return AnalysisReport(
        pcap_path=str(path),
        total_packets=total_packets,
        total_bytes=total_bytes,
        duration_seconds=round(duration, 4),
        avg_pps=round(avg_pps, 2),
        peak_pps=peak_pps,
        protocol_counts=dict(protocol_counts),
        top_src_ips=src_ip_counts.most_common(5),
        top_dst_ips=dst_ip_counts.most_common(5),
        top_dst_ports=dst_port_counts.most_common(5),
        top_flows=top_flows,
        findings=findings,
    )


def _window_bounds(windows: dict[str, list[float]], key: str) -> tuple[float | None, float | None]:
    pair = windows.get(key)
    if not pair:
        return None, None
    return pair[0], pair[1]


def _detect_anomalies(
    *,
    cfg: AnalyzerThresholds,
    total_packets: int,
    src_ip_counts: Counter[str],
    ip_second_buckets: dict[str, Counter[int]],
    ip_to_ports: dict[str, set[int]],
    syn_counts: Counter[str],
    handshake_completed: Counter[str],
    bruteforce_counts: Counter[tuple[str, int]],
    icmp_counts: Counter[tuple[str, str]],
    dns_query_counts: Counter[str],
    dns_long_label_counts: Counter[str],
    dns_dga_domains: dict[str, set[str]],
    dst_port_counts: Counter[int],
    large_packet_count: int,
    fragment_counts: Counter[str],
    udp_count: int,
    udp_second_buckets: Counter[int],
    target_sources: dict[tuple[str, int | None], Counter[str]],
    arp_ip_macs: dict[str, set[str]],
    beacon_timestamps: dict[tuple[str, str, int], list[float]],
    windows: dict[str, list[float]],
) -> list[AnomalyFinding]:
    if total_packets == 0:
        return []

    findings: list[AnomalyFinding] = []

    # 1. High volume / DDoS from single IP
    for ip, count in src_ip_counts.items():
        ratio = count / total_packets
        peak_ip_pps = max(ip_second_buckets.get(ip, {}).values(), default=0)
        ratio_hit = (
            total_packets > 20
            and ratio > cfg.ddos_traffic_ratio
            and count >= 50
            and peak_ip_pps >= 20
        )
        burst_hit = count >= cfg.ddos_min_packets and peak_ip_pps >= cfg.ddos_peak_pps
        if ratio_hit or burst_hit:
            first_seen, last_seen = _window_bounds(windows, f"src:{ip}")
            findings.append(
                AnomalyFinding(
                    scenario_id="ddos_volume",
                    name="High Volume / Potential DDoS",
                    severity="high",
                    source_ip=ip,
                    mitre_id=_mitre_for("ddos_volume"),
                    first_seen=first_seen,
                    last_seen=last_seen,
                    description=(
                        f"IP {ip} generated {count} packets ({ratio:.1%} of capture, "
                        f"peak {peak_ip_pps} pps)."
                    ),
                    evidence={"packets": count, "ratio": round(ratio, 4), "peak_pps": peak_ip_pps},
                )
            )

    # 2. Port scanning
    for ip, ports in ip_to_ports.items():
        if len(ports) > cfg.port_scan_unique_ports:
            first_seen, last_seen = _window_bounds(windows, f"scan:{ip}")
            findings.append(
                AnomalyFinding(
                    scenario_id="port_scan",
                    name="Port Scanning Detected",
                    severity="medium",
                    source_ip=ip,
                    mitre_id=_mitre_for("port_scan"),
                    first_seen=first_seen,
                    last_seen=last_seen,
                    description=f"IP {ip} probed {len(ports)} unique destination ports.",
                    evidence={"unique_ports": len(ports)},
                )
            )

    # 3. SYN flood
    for ip, syn_cnt in syn_counts.items():
        completed = handshake_completed.get(ip, 0)
        completion_ratio = completed / syn_cnt if syn_cnt else 1.0
        if (
            syn_cnt > cfg.syn_flood_min_syn
            and completion_ratio <= cfg.syn_flood_max_completion_ratio
        ):
            first_seen, last_seen = _window_bounds(windows, f"syn:{ip}")
            findings.append(
                AnomalyFinding(
                    scenario_id="syn_flood",
                    name="Potential SYN Flood",
                    severity="high",
                    source_ip=ip,
                    mitre_id=_mitre_for("syn_flood"),
                    first_seen=first_seen,
                    last_seen=last_seen,
                    description=(
                        f"IP {ip} sent {syn_cnt} SYN packets with only {completed} completed "
                        f"handshakes ({completion_ratio:.1%} completion)."
                    ),
                    evidence={
                        "syn_packets": syn_cnt,
                        "completed_handshakes": completed,
                        "completion_ratio": round(completion_ratio, 4),
                    },
                )
            )

    # 4. SSH / RDP brute-force attempts
    for (ip, dport), attempts in bruteforce_counts.items():
        if attempts > cfg.bruteforce_min_attempts:
            first_seen, last_seen = _window_bounds(windows, f"brute:{ip}:{dport}")
            findings.append(
                AnomalyFinding(
                    scenario_id="ssh_bruteforce",
                    name="Brute-Force Activity",
                    severity="high",
                    source_ip=ip,
                    target=f"port:{dport}",
                    mitre_id=_mitre_for("ssh_bruteforce"),
                    first_seen=first_seen,
                    last_seen=last_seen,
                    description=f"IP {ip} made {attempts} connection attempts to port {dport}.",
                    evidence={"attempts": attempts, "port": dport},
                )
            )

    # 5. ICMP / ICMPv6 flood
    for (ip, proto), count in icmp_counts.items():
        if count > cfg.icmp_flood_min_packets:
            sid = "ipv6_icmp" if proto == "ICMPv6" else "icmp_flood"
            w_key = f"icmpv6:{ip}" if proto == "ICMPv6" else f"icmp:{ip}"
            first_seen, last_seen = _window_bounds(windows, w_key)
            findings.append(
                AnomalyFinding(
                    scenario_id=sid,
                    name=f"{proto} Flood / Ping Sweep",
                    severity="medium",
                    source_ip=ip,
                    mitre_id=_mitre_for(sid),
                    first_seen=first_seen,
                    last_seen=last_seen,
                    description=f"IP {ip} sent {count} {proto} packets.",
                    evidence={"packets": count, "protocol": proto},
                )
            )

    # 6. High DNS volume / tunneling
    dns_ips = set(dns_query_counts) | set(dns_long_label_counts)
    for ip in sorted(dns_ips):
        q_count = dns_query_counts.get(ip, 0)
        long_cnt = dns_long_label_counts.get(ip, 0)
        if q_count > cfg.dns_tunnel_min_queries or long_cnt >= 10:
            first_seen, last_seen = _window_bounds(windows, f"dns:{ip}")
            findings.append(
                AnomalyFinding(
                    scenario_id="dns_tunnel",
                    name="High DNS Volume / Potential Tunneling",
                    severity="high",
                    source_ip=ip,
                    mitre_id=_mitre_for("dns_tunnel"),
                    first_seen=first_seen,
                    last_seen=last_seen,
                    description=(
                        f"IP {ip} issued {q_count} DNS queries "
                        f"({long_cnt} with labels >= {cfg.dns_long_label_length} chars)."
                    ),
                    evidence={"queries": q_count, "long_label_queries": long_cnt},
                )
            )

    # 7. Legacy / risky ports
    for port in cfg.risky_ports:
        count = dst_port_counts.get(port, 0)
        if count > cfg.risky_port_min_packets:
            first_seen, last_seen = _window_bounds(windows, f"port:{port}")
            findings.append(
                AnomalyFinding(
                    scenario_id="risky_ports",
                    name="Legacy / Risky Port Activity",
                    severity="medium",
                    target=f"port:{port}",
                    mitre_id=_mitre_for("risky_ports"),
                    first_seen=first_seen,
                    last_seen=last_seen,
                    description=f"Detected {count} packets targeting risky port {port}.",
                    evidence={"port": port, "packets": count},
                )
            )

    # 8. Oversized packets
    if large_packet_count > cfg.large_packet_min_count:
        first_seen, last_seen = _window_bounds(windows, "large_packets")
        findings.append(
            AnomalyFinding(
                scenario_id="large_packets",
                name="Large Packets / Exfiltration Indicator",
                severity="medium",
                mitre_id=_mitre_for("large_packets"),
                first_seen=first_seen,
                last_seen=last_seen,
                description=(
                    f"Found {large_packet_count} packets exceeding {cfg.large_packet_mtu} bytes."
                ),
                evidence={"large_packets": large_packet_count, "mtu": cfg.large_packet_mtu},
            )
        )

    # 9. UDP traffic spike
    udp_ratio = udp_count / total_packets
    peak_udp_pps = max(udp_second_buckets.values(), default=0)
    if (total_packets > 20 and udp_ratio > cfg.udp_spike_ratio) or (
        peak_udp_pps >= cfg.udp_spike_burst_pps
    ):
        first_seen, last_seen = _window_bounds(windows, "udp")
        findings.append(
            AnomalyFinding(
                scenario_id="udp_spike",
                name="UDP Traffic Spike",
                severity="medium",
                mitre_id=_mitre_for("udp_spike"),
                first_seen=first_seen,
                last_seen=last_seen,
                description=(
                    f"UDP traffic accounts for {udp_count} packets ({udp_ratio:.1%} of capture, "
                    f"peak {peak_udp_pps} pps)."
                ),
                evidence={
                    "udp_packets": udp_count,
                    "udp_ratio": round(udp_ratio, 4),
                    "peak_udp_pps": peak_udp_pps,
                },
            )
        )

    # 10. Distributed botnet fan-in
    botnet_flagged = False
    for (dst_ip, dport), sources in target_sources.items():
        low_vol_sources = [c for c in sources.values() if c <= cfg.botnet_max_avg_pkts_per_src]
        unique_low_vol = len(low_vol_sources)
        if unique_low_vol >= cfg.botnet_min_unique_sources:
            avg_per_src = sum(low_vol_sources) / unique_low_vol
            botnet_flagged = True
            first_seen, last_seen = _window_bounds(windows, f"target:{dst_ip}:{dport}")
            findings.append(
                AnomalyFinding(
                    scenario_id="botnet_distributed",
                    name="Distributed Activity / Botnet Signal",
                    severity="critical",
                    target=f"{dst_ip}:{dport}",
                    mitre_id=_mitre_for("botnet_distributed"),
                    first_seen=first_seen,
                    last_seen=last_seen,
                    description=(
                        f"{unique_low_vol} unique low-volume source IPs targeted "
                        f"{dst_ip}:{dport} (avg {avg_per_src:.2f} packets/source)."
                    ),
                    evidence={
                        "unique_sources": unique_low_vol,
                        "avg_packets_per_source": round(avg_per_src, 2),
                    },
                )
            )

    if (
        not botnet_flagged
        and len(src_ip_counts) > cfg.botnet_min_unique_sources
        and total_packets < len(src_ip_counts) * cfg.botnet_max_avg_pkts_per_src
    ):
        findings.append(
            AnomalyFinding(
                scenario_id="botnet_distributed",
                name="Distributed Activity / Botnet Signal",
                severity="critical",
                mitre_id=_mitre_for("botnet_distributed"),
                description=(
                    f"High unique source IP count ({len(src_ip_counts)}) relative to "
                    f"total packets ({total_packets})."
                ),
                evidence={"unique_sources": len(src_ip_counts), "total_packets": total_packets},
            )
        )

    # 11. ARP spoofing
    for ip, macs in arp_ip_macs.items():
        if len(macs) > 1:
            first_seen, last_seen = _window_bounds(windows, f"arp:{ip}")
            findings.append(
                AnomalyFinding(
                    scenario_id="arp_spoof",
                    name="ARP Spoofing / IP-MAC Conflict",
                    severity="critical",
                    target=ip,
                    mitre_id=_mitre_for("arp_spoof"),
                    first_seen=first_seen,
                    last_seen=last_seen,
                    description=(
                        f"IP {ip} was advertised by {len(macs)} distinct MACs: "
                        f"{', '.join(sorted(macs))}."
                    ),
                    evidence={"ip": ip, "macs": sorted(macs)},
                )
            )

    # 12. Periodic C2 beaconing
    for (src_ip, dst_ip, dport), timestamps in beacon_timestamps.items():
        if len(timestamps) < cfg.beacon_min_intervals + 1:
            continue
        ts_sorted = sorted(timestamps)
        deltas = [
            t2 - t1
            for t1, t2 in zip(ts_sorted, ts_sorted[1:], strict=False)
            if (t2 - t1) >= 0.5
        ]
        if len(deltas) < cfg.beacon_min_intervals:
            continue
        mean_delta = statistics.mean(deltas)
        if mean_delta <= 0:
            continue
        cv = statistics.pstdev(deltas) / mean_delta
        if cv <= cfg.beacon_max_cv:
            findings.append(
                AnomalyFinding(
                    scenario_id="c2_beacon",
                    name="Periodic C2 Beaconing",
                    severity="high",
                    source_ip=src_ip,
                    target=f"{dst_ip}:{dport}",
                    mitre_id=_mitre_for("c2_beacon"),
                    first_seen=ts_sorted[0],
                    last_seen=ts_sorted[-1],
                    description=(
                        f"Regular periodic connections from {src_ip} to {dst_ip}:{dport} "
                        f"(mean interval {mean_delta:.2f}s, CV={cv:.3f})."
                    ),
                    evidence={
                        "intervals": len(deltas),
                        "mean_interval_sec": round(mean_delta, 3),
                        "coefficient_of_variation": round(cv, 4),
                    },
                )
            )

    # 13. High-entropy DNS DGA queries
    for ip, domains in dns_dga_domains.items():
        if len(domains) >= cfg.dns_dga_min_queries:
            first_seen, last_seen = _window_bounds(windows, f"dga:{ip}")
            findings.append(
                AnomalyFinding(
                    scenario_id="dns_dga",
                    name="Potential DGA DNS Activity",
                    severity="high",
                    source_ip=ip,
                    mitre_id=_mitre_for("dns_dga"),
                    first_seen=first_seen,
                    last_seen=last_seen,
                    description=(
                        f"IP {ip} queried {len(domains)} distinct high-entropy domain names."
                    ),
                    evidence={"high_entropy_domains": len(domains)},
                )
            )

    # 14. IP fragmentation / evasion activity
    for ip, frag_cnt in fragment_counts.items():
        if frag_cnt >= cfg.fragment_min_count:
            first_seen, last_seen = _window_bounds(windows, f"frag:{ip}")
            findings.append(
                AnomalyFinding(
                    scenario_id="ip_fragmentation",
                    name="Excessive IP Fragmentation / Potential Evasion",
                    severity="medium",
                    source_ip=ip,
                    mitre_id=_mitre_for("ip_fragmentation"),
                    first_seen=first_seen,
                    last_seen=last_seen,
                    description=f"IP {ip} emitted {frag_cnt} fragmented IPv4 packets.",
                    evidence={"fragment_packets": frag_cnt},
                )
            )

    return findings
