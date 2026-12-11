"""Report formatters for AnalysisReport (text, JSON, CSV, Markdown)."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict
from pathlib import Path

from rich.console import Console
from rich.table import Table

from pcap_test_generator.models import AnalysisReport


def format_report(report: AnalysisReport, fmt: str = "text", use_color: bool = True) -> str:
    """Format an AnalysisReport into 'text', 'json', 'csv', or 'markdown'."""
    fmt_lower = fmt.lower()
    if fmt_lower == "json":
        return json.dumps(asdict(report), indent=2)
    if fmt_lower == "csv":
        return _format_csv(report)
    if fmt_lower in {"md", "markdown"}:
        return _format_markdown(report)
    if fmt_lower == "text":
        return _format_text(report, use_color=use_color)
    raise ValueError(f"Unsupported output format '{fmt}'. Choose from: text, json, csv, markdown.")


def write_report(
    report: AnalysisReport,
    output_path: str | Path,
    fmt: str = "json",
) -> Path:
    """Write a formatted report to disk and return its Path."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    content = format_report(report, fmt=fmt, use_color=False)
    path.write_text(content, encoding="utf-8")
    return path


def _format_csv(report: AnalysisReport) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["scenario_id", "name", "severity", "source_ip", "target", "description", "evidence"]
    )
    for finding in report.findings:
        writer.writerow(
            [
                finding.scenario_id,
                finding.name,
                finding.severity,
                finding.source_ip or "",
                finding.target or "",
                finding.description,
                json.dumps(finding.evidence, sort_keys=True),
            ]
        )
    return buf.getvalue()


def _format_markdown(report: AnalysisReport) -> str:
    lines = [
        f"# PCAP Analysis Report: `{report.pcap_path}`",
        "",
        "## Capture Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total Packets | {report.total_packets} |",
        f"| Total Bytes | {report.total_bytes} |",
        f"| Duration (s) | {report.duration_seconds} |",
        f"| Average PPS | {report.avg_pps} |",
        f"| Peak 1s PPS | {report.peak_pps} |",
        f"| Anomalies Detected | {len(report.findings)} |",
        "",
        "## Protocol Distribution",
        "",
    ]
    for proto, cnt in sorted(report.protocol_counts.items(), key=lambda kv: kv[1], reverse=True):
        lines.append(f"- **{proto}**: {cnt}")

    lines.extend(["", "## Detected Anomalies", ""])
    if not report.findings:
        lines.append("No anomalies matched the configured heuristics.")
    else:
        lines.extend(
            [
                "| Severity | Scenario | MITRE | Source | Target | Details |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in report.findings:
            lines.append(
                f"| {f.severity.upper()} | {f.name} (`{f.scenario_id}`) | "
                f"{f.mitre_id or '-'} | {f.source_ip or '-'} | "
                f"{f.target or '-'} | {f.description} |"
            )

    return "\n".join(lines) + "\n"


def _format_text(report: AnalysisReport, use_color: bool = True) -> str:
    buf = io.StringIO()
    console = Console(file=buf, force_terminal=use_color, no_color=not use_color, width=100)

    console.print(f"[bold cyan]PCAP Analysis Report:[/bold cyan] {report.pcap_path}")
    console.print(
        f"Packets: [bold]{report.total_packets}[/bold] | "
        f"Bytes: [bold]{report.total_bytes}[/bold] | "
        f"Duration: [bold]{report.duration_seconds}s[/bold] | "
        f"Avg PPS: [bold]{report.avg_pps}[/bold] | "
        f"Peak PPS: [bold]{report.peak_pps}[/bold]"
    )

    if report.protocol_counts:
        proto_str = ", ".join(
            f"{k}: {v}"
            for k, v in sorted(report.protocol_counts.items(), key=lambda kv: kv[1], reverse=True)
        )
        console.print(f"Protocols: {proto_str}")

    if report.top_src_ips:
        ip_table = Table(title="Top Source IPs", show_header=True)
        ip_table.add_column("Source IP")
        ip_table.add_column("Packets", justify="right")
        for ip, cnt in report.top_src_ips:
            ip_table.add_row(ip, str(cnt))
        console.print(ip_table)

    if report.top_dst_ports:
        port_table = Table(title="Top Destination Ports", show_header=True)
        port_table.add_column("Port", justify="right")
        port_table.add_column("Packets", justify="right")
        for port, cnt in report.top_dst_ports:
            port_table.add_row(str(port), str(cnt))
        console.print(port_table)

    if not report.findings:
        console.print("[green]No network anomalies matched the configured heuristics.[/green]")
    else:
        finding_table = Table(
            title=f"Anomaly Detection Report ({len(report.findings)} triggered)",
            show_header=True,
        )
        finding_table.add_column("Severity")
        finding_table.add_column("Scenario")
        finding_table.add_column("MITRE")
        finding_table.add_column("Details")
        severity_styles = {
            "critical": "bold red",
            "high": "red",
            "medium": "yellow",
            "low": "blue",
        }
        for f in report.findings:
            style = severity_styles.get(f.severity, "white")
            finding_table.add_row(
                f"[{style}]{f.severity.upper()}[/{style}]",
                f"{f.name}\n({f.scenario_id})",
                f.mitre_id or "-",
                f.description,
            )
        console.print(finding_table)

    return buf.getvalue()
