"""Tests for AnalysisReport formatters and file writers."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from pcap_test_generator.models import AnalysisReport, AnomalyFinding, FlowSummary
from pcap_test_generator.reporters import format_report, write_report


@pytest.fixture
def sample_report() -> AnalysisReport:
    return AnalysisReport(
        pcap_path="sample.pcap",
        total_packets=100,
        total_bytes=12000,
        duration_seconds=2.5,
        avg_pps=40.0,
        peak_pps=80,
        protocol_counts={"TCP": 80, "UDP": 20},
        top_src_ips=[("192.168.1.50", 80)],
        top_dst_ips=[("192.168.1.1", 100)],
        top_dst_ports=[(80, 80), (53, 20)],
        top_flows=[
            FlowSummary(
                src_ip="192.168.1.50",
                dst_ip="192.168.1.1",
                sport=50000,
                dport=80,
                protocol="TCP",
                packets=80,
                bytes_total=9600,
            )
        ],
        findings=[
            AnomalyFinding(
                scenario_id="syn_flood",
                name="Potential SYN Flood",
                severity="high",
                source_ip="192.168.1.50",
                description="IP 192.168.1.50 sent 80 SYN packets.",
                evidence={"syn_packets": 80},
            )
        ],
    )


def test_format_json_csv_markdown_text(sample_report: AnalysisReport) -> None:
    parsed_json = json.loads(format_report(sample_report, fmt="json"))
    assert parsed_json["total_packets"] == 100
    assert parsed_json["findings"][0]["scenario_id"] == "syn_flood"

    csv_text = format_report(sample_report, fmt="csv")
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert len(rows) == 2
    assert rows[1][0] == "syn_flood"

    md_text = format_report(sample_report, fmt="markdown")
    assert "# PCAP Analysis Report" in md_text
    assert "`syn_flood`" in md_text

    plain_text = format_report(sample_report, fmt="text", use_color=False)
    assert "Potential SYN Flood" in plain_text


def test_write_report_and_invalid_format(sample_report: AnalysisReport, tmp_path: Path) -> None:
    out_file = tmp_path / "reports" / "out.md"
    written = write_report(sample_report, out_file, fmt="markdown")
    assert written.exists()
    assert "sample.pcap" in written.read_text(encoding="utf-8")

    with pytest.raises(ValueError, match="Unsupported output format"):
        format_report(sample_report, fmt="xml")
