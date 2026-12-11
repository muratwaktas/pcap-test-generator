"""SOC / Blue Team CTF challenge generator and automated answer verifier."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pcap_test_generator.generator import generate_pcap
from pcap_test_generator.models import CtfKitSummary, CtfQuestion, GroundTruthManifest
from pcap_test_generator.storylines import build_storyline_config


def _build_questions(manifest: GroundTruthManifest) -> list[CtfQuestion]:
    malicious = [e for e in manifest.entries if e.is_malicious]
    if not malicious:
        return []

    first_stage = min(malicious, key=lambda e: e.start_time)
    all_attackers = sorted({ip for e in malicious for ip in e.source_ips})
    mitres = sorted({e.mitre_id for e in malicious if e.mitre_id})
    total_mal_bytes = sum(e.byte_count for e in malicious)

    questions = [
        CtfQuestion(
            question_id="q1_first_attacker_ip",
            prompt="What is the source IP address of the earliest malicious phase?",
            expected_answer=first_stage.source_ips[0] if first_stage.source_ips else "",
            hint="Inspect the earliest anomalous activity in the capture timeline.",
        ),
        CtfQuestion(
            question_id="q2_first_scenario",
            prompt="Which attack scenario_id occurred first in the kill-chain?",
            expected_answer=first_stage.scenario_id,
            hint=(
                "Look at the first phase's traffic pattern "
                "(e.g., port_scan, arp_spoof, icmp_flood)."
            ),
        ),
        CtfQuestion(
            question_id="q3_malicious_packet_count",
            prompt="How many total malicious packets were generated across all attack phases?",
            expected_answer=str(manifest.malicious_packets),
            hint="Exclude benign baseline packets from the total packet count.",
        ),
        CtfQuestion(
            question_id="q4_total_malicious_bytes",
            prompt="What is the total byte volume across all malicious packets?",
            expected_answer=str(total_mal_bytes),
            hint="Sum frame lengths across the malicious flows.",
        ),
        CtfQuestion(
            question_id="q5_mitre_techniques",
            prompt="List the comma-separated MITRE ATT&CK technique IDs observed (sorted).",
            expected_answer=",".join(mitres),
            hint="Map each phase (recon, credential access, lateral movement, C2, exfil).",
        ),
    ]

    if len(all_attackers) > 1:
        questions.append(
            CtfQuestion(
                question_id="q6_unique_attacker_ips",
                prompt="How many unique source IPs participated across all malicious phases?",
                expected_answer=str(len(all_attackers)),
                hint="Count distinct source IPs involved in attack stages.",
            )
        )

    return questions


def generate_ctf_kit(
    output_dir: str | Path,
    *,
    storyline: str = "apt_intrusion",
    seed: int | None = 42,
    evasion: str | None = None,
    topology: str | None = None,
) -> CtfKitSummary:
    """Generate a complete SOC CTF challenge directory with PCAP, brief, and answer key."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    pcap_path = out_dir / "challenge.pcap"
    gt_path = out_dir / "ground_truth.json"
    challenge_md_path = out_dir / "challenge.md"
    answer_key_path = out_dir / "answer_key.json"

    cfg = build_storyline_config(
        storyline,
        output_path=pcap_path,
        seed=seed,
        evasion=evasion,
        topology=topology,
        ground_truth_path=gt_path,
    )
    summary = generate_pcap(cfg)
    assert summary.manifest is not None
    summary.manifest.storyline = storyline
    gt_payload = json.loads(gt_path.read_text(encoding="utf-8")) | {"storyline": storyline}
    gt_path.write_text(json.dumps(gt_payload, indent=2), encoding="utf-8")

    questions = _build_questions(summary.manifest)
    answer_key = {q.question_id: q.expected_answer for q in questions}
    answer_key_path.write_text(json.dumps(answer_key, indent=2), encoding="utf-8")

    md_lines = [
        f"# SOC Investigation Challenge: `{storyline}`",
        "",
        "## Incident Brief",
        "",
        f"- **Capture File:** `{pcap_path.name}`",
        f"- **Total Packets:** {summary.total_packets}",
        f"- **Topology:** {topology or 'flat-lan'}",
        f"- **Evasion Profile:** {evasion or 'none'}",
        "",
        "Analyze the packet capture and answer the investigation questions below.",
        "Save your answers in a JSON object keyed by `question_id` and validate them with:",
        "",
        f"```bash\n"
        f"pcap-gen verify-ctf --answer-key {answer_key_path} --answers my_answers.json\n"
        f"```",
        "",
        "## Investigation Questions",
        "",
    ]
    for q in questions:
        md_lines.append(f"### `{q.question_id}`")
        md_lines.append(f"{q.prompt}")
        if q.hint:
            md_lines.append(f"> Hint: {q.hint}")
        md_lines.append("")

    challenge_md_path.write_text("\n".join(md_lines), encoding="utf-8")
    return CtfKitSummary(
        output_dir=out_dir,
        pcap_path=pcap_path,
        ground_truth_path=gt_path,
        challenge_md_path=challenge_md_path,
        answer_key_path=answer_key_path,
        questions=questions,
    )


def verify_ctf_answers(
    answer_key_path: str | Path,
    submitted_answers_path: str | Path,
) -> dict[str, Any]:
    """Grade submitted CTF JSON answers against the generated answer_key.json."""
    key_raw = json.loads(Path(answer_key_path).read_text(encoding="utf-8"))
    sub_raw = json.loads(Path(submitted_answers_path).read_text(encoding="utf-8"))

    results: list[dict[str, Any]] = []
    correct = 0
    for qid, expected in key_raw.items():
        actual = str(sub_raw.get(qid, "")).strip()
        exp_norm = str(expected).strip()
        # Allow whitespace-insensitive comma lists as well as exact matches
        actual_norm = ",".join(part.strip().lower() for part in actual.split(","))
        expected_norm = ",".join(part.strip().lower() for part in exp_norm.split(","))
        passed = actual_norm == expected_norm and actual_norm != ""
        if passed:
            correct += 1
        results.append(
            {
                "question_id": qid,
                "passed": passed,
                "submitted": actual,
                "expected": exp_norm,
            }
        )

    total = len(key_raw)
    score_pct = round((correct / total) * 100.0, 2) if total > 0 else 0.0
    return {
        "correct": correct,
        "total": total,
        "score_percent": score_pct,
        "details": results,
    }
