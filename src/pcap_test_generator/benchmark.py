"""Detection benchmarking engine against ground-truth manifests."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from pcap_test_generator.models import (
    AnalysisReport,
    BenchmarkResult,
    GroundTruthManifest,
    ScenarioBenchmarkDetail,
)

_SURICATA_KEYWORD_MAP: dict[str, tuple[str, ...]] = {
    "port_scan": ("scan", "nmap", "portscan"),
    "syn_flood": ("syn flood", "syn_flood"),
    "ssh_bruteforce": ("ssh", "brute", "rdp"),
    "icmp_flood": ("icmp", "ping flood"),
    "dns_tunnel": ("dns tunnel", "txt", "dns"),
    "risky_ports": ("telnet", "smb", "ftp"),
    "large_packets": ("exfil", "large", "mtu"),
    "udp_spike": ("udp", "amplification"),
    "botnet_distributed": ("botnet", "ddos"),
    "arp_spoof": ("arp", "spoof"),
    "c2_beacon": ("beacon", "c2", "command and control"),
    "dns_dga": ("dga",),
    "ddos_volume": ("ddos", "flood"),
    "ipv6_icmp": ("icmpv6",),
}


def benchmark_report(
    manifest: GroundTruthManifest,
    report: AnalysisReport,
) -> BenchmarkResult:
    """Compute Precision, Recall, F1, latency, and evasion resilience for AnalysisReport."""
    malicious_entries = [e for e in manifest.entries if e.is_malicious]
    expected_ids = {e.scenario_id for e in malicious_entries}
    detected_by_id: dict[str, list[float]] = {}
    for f in report.findings:
        if f.scenario_id == "ip_fragmentation":
            continue
        ts_list = detected_by_id.setdefault(f.scenario_id, [])
        if f.first_seen is not None:
            ts_list.append(f.first_seen)

    return _score_detections(
        source_type="internal_analyzer",
        malicious_entries=malicious_entries,
        expected_ids=expected_ids,
        detected_by_id=detected_by_id,
    )


def benchmark_suricata_eve(
    manifest: GroundTruthManifest,
    eve_json_path: str | Path,
) -> BenchmarkResult:
    """Evaluate Suricata eve.json alert output against a GroundTruthManifest."""
    path = Path(eve_json_path)
    if not path.exists():
        raise FileNotFoundError(f"Suricata eve.json not found: {path}")

    malicious_entries = [e for e in manifest.entries if e.is_malicious]
    expected_ids = {e.scenario_id for e in malicious_entries}
    detected_by_id: dict[str, list[float]] = {}

    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        event = json.loads(line)
        if event.get("event_type") != "alert":
            continue
        alert = event.get("alert", {})
        sig = str(alert.get("signature", "")).lower()
        metadata = alert.get("metadata", {}) or {}
        explicit_sid = metadata.get("scenario_id")
        matched_sid: str | None = None
        if isinstance(explicit_sid, list) and explicit_sid:
            matched_sid = str(explicit_sid[0])
        elif isinstance(explicit_sid, str):
            matched_sid = explicit_sid
        else:
            for sid, keywords in _SURICATA_KEYWORD_MAP.items():
                if any(kw in sig for kw in keywords):
                    matched_sid = sid
                    break
        if matched_sid:
            detected_by_id.setdefault(matched_sid, [])

    return _score_detections(
        source_type="suricata_eve",
        malicious_entries=malicious_entries,
        expected_ids=expected_ids,
        detected_by_id=detected_by_id,
    )


def _score_detections(
    *,
    source_type: str,
    malicious_entries: list,
    expected_ids: set[str],
    detected_by_id: dict[str, list[float]],
) -> BenchmarkResult:
    tp = 0
    fn = 0
    details: list[ScenarioBenchmarkDetail] = []
    evasion_total = 0
    evasion_hits = 0

    for entry in malicious_entries:
        hit = entry.scenario_id in detected_by_id
        latency: float | None = None
        if hit:
            tp += 1
            seen_times = detected_by_id[entry.scenario_id]
            if seen_times:
                latency = round(max(0.0, min(seen_times) - entry.start_time), 4)
        else:
            fn += 1

        if entry.evasion_profile:
            evasion_total += 1
            if hit:
                evasion_hits += 1

        details.append(
            ScenarioBenchmarkDetail(
                scenario_id=entry.scenario_id,
                evasion_profile=entry.evasion_profile,
                expected=True,
                detected=hit,
                outcome="TP" if hit else "FN",
                detection_latency_sec=latency,
            )
        )

    fp_ids = sorted(set(detected_by_id) - expected_ids)
    fp = len(fp_ids)
    for fp_id in fp_ids:
        details.append(
            ScenarioBenchmarkDetail(
                scenario_id=fp_id,
                evasion_profile=None,
                expected=False,
                detected=True,
                outcome="FP",
            )
        )

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else (1.0 if fn == 0 else 0.0)
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 1.0
    f1 = (
        round((2 * precision * recall) / (precision + recall), 4)
        if (precision + recall) > 0
        else 0.0
    )
    evasion_score = round(evasion_hits / evasion_total, 4) if evasion_total > 0 else recall

    return BenchmarkResult(
        source_type=source_type,
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        precision=precision,
        recall=recall,
        f1_score=f1,
        evasion_resilience_score=evasion_score,
        details=details,
    )


def format_benchmark(result: BenchmarkResult, fmt: str = "text") -> str:
    """Format a BenchmarkResult as plain text or JSON."""
    if fmt.lower() == "json":
        return json.dumps(asdict(result), indent=2)

    lines = [
        f"Benchmark Source: {result.source_type}",
        f"TP={result.true_positives}  FP={result.false_positives}  FN={result.false_negatives}",
        (
            f"Precision={result.precision:.2%}  Recall={result.recall:.2%}  "
            f"F1={result.f1_score:.2%}  Evasion Resilience={result.evasion_resilience_score:.2%}"
        ),
        "Per-Scenario Breakdown:",
    ]
    for d in result.details:
        ev = f" [evasion={d.evasion_profile}]" if d.evasion_profile else ""
        lat = f" latency={d.detection_latency_sec}s" if d.detection_latency_sec is not None else ""
        lines.append(f"  - {d.outcome:<2} | {d.scenario_id}{ev}{lat}")
    return "\n".join(lines)
