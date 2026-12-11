# PCAP Test Traffic Generator, Evasion Lab & Detection Benchmark Studio 🧪📡

A **Python + Scapy** detection engineering toolkit for generating realistic synthetic and hybrid `.pcap` captures, simulating network topologies and adversarial IDS evasions, benchmarking detectors against ground-truth labels, exporting Suricata/Sigma/Wireshark rules, and creating Blue Team SOC CTF labs.

> ⚠️ All synthetic IP addresses use private RFC 1918 ranges or documentation blocks (RFC 5737 `203.0.113.0/24`, `198.51.100.0/24`, RFC 3849 `2001:db8::/32`). **No real traffic is sent over the network**; packets are only written to `.pcap` files on disk.

---

## 🚀 Capabilities

- **15 Traffic Scenarios + MITRE ATT&CK Mapping:**
  - *Default 10:* `ddos_volume` (`T1498`), `port_scan` (`T1046`), `syn_flood` (`T1499.001`), `ssh_bruteforce` (`T1110.001`), `icmp_flood` (`T1498.001`), `dns_tunnel` (`T1071.004`), `risky_ports` (`T1021.002`), `large_packets` (`T1048`), `udp_spike` (`T1498.001`), `botnet_distributed` (`T1498.002`)
  - *Optional 5:* `baseline_normal` (TCP 3-way handshakes, HTTP, normal DNS), `arp_spoof` (`T1557.002`), `c2_beacon` (`T1071.001`), `dns_dga` (`T1568.002`), `ipv6_icmp` (`T1498.001`)
- **Multi-Stage Kill-Chain Storylines & Timeline Interleaving:** Built-in `apt_intrusion`, `ransomware_prep`, and `ddos_campaign` storylines (plus custom YAML/JSON) chronologically interleaved (`heapq.merge`) with background normal traffic.
- **Digital Twin Network Topology Simulator:** Models network zones (`corp_lan`, `dmz`, `external`), realistic router hop TTL decay, gateway MAC rewriting, and stateful NAT translation (`--topology corp_default` or [configs/corp_topology.yaml](configs/corp_topology.yaml)).
- **Adversarial Evasion & Mutation Engine:** Stress-test IDS/analyzers with `low_and_slow`, `decoy_storm`, `jitter_c2`, `fragmentation`, and `ttl_manipulation` profiles.
- **Ground-Truth & Benchmark Engine (`benchmark`):** Outputs `ground_truth.json` alongside captures and evaluates either the built-in analyzer or Suricata `eve.json` with Precision, Recall, F1-Score, detection latency, and Evasion Resilience Score.
- **Real PCAP Sanitizer & Surgical Injector (`sanitize`, `inject`):** Anonymizes IPv4/IPv6/MACs (and optional L7 payloads) in real captures, or injects time-aligned attack scenarios/storylines into existing background PCAPs.
- **Detection Rule Exporter (`export-rules`):** Generates Suricata `.rules`, Sigma YAML rules, and Wireshark display filters directly from analysis findings.
- **SOC / Blue Team CTF Studio (`ctf`, `verify-ctf`):** Builds complete investigation labs (`challenge.pcap`, `challenge.md`, `ground_truth.json`, `answer_key.json`) and automatically grades analyst answers.

---

## 📁 Project Structure

```text
pcap-test-generator/
├── .github/workflows/ci.yml              # GitHub Actions (ruff + pytest)
├── configs/
│   ├── corp_topology.yaml                # Example Digital Twin network topology
│   └── default_scenarios.yaml            # Example scenario YAML configuration
├── src/pcap_test_generator/
│   ├── __init__.py
│   ├── models.py                         # Dataclasses for configs, flows, ground truth, benchmarks
│   ├── scenarios.py                      # 15 registered L2-L4/L7 packet scenario builders
│   ├── evasion.py                        # 5 adversarial evasion/mutation profiles
│   ├── topology.py                       # Digital Twin zone/TTL/MAC/NAT simulator
│   ├── storylines.py                     # Multi-stage kill-chain storylines
│   ├── generator.py                      # Streaming PcapWriter + K-way timeline interleaver
│   ├── analyzer.py                       # Streaming PcapReader stats & anomaly detector
│   ├── benchmark.py                      # Precision/Recall/F1 & Suricata eve.json evaluator
│   ├── pcap_ops.py                       # PCAP anonymizer (sanitize) & surgical injector (inject)
│   ├── rules_exporter.py                 # Suricata / Sigma / Wireshark filter exporter
│   ├── ctf.py                            # SOC CTF challenge generator & verifier
│   ├── reporters.py                      # Text (Rich), JSON, CSV, and Markdown formatters
│   └── cli.py                            # Unified CLI (`pcap-gen`)
├── tests/                                # Pytest unit & integration suite
├── generate_pcap.py                      # Backward-compatible generator entrypoint
├── script.py                             # Backward-compatible analyzer entrypoint
├── pyproject.toml                        # Package metadata, CLI script, ruff & pytest config
├── requirements.txt                      # Runtime dependencies
├── LICENSE                               # MIT License
└── README.md
```

---

## 📦 Installation

> **Requirements:** Python 3.10+

```bash
git clone https://github.com/muratwaktas/pcap-test-generator.git
cd pcap-test-generator

python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows:     .venv\Scripts\activate

pip install -e ".[dev]"
```

---

## ⚙️ Usage Examples

### 1. Backward-Compatible Quick Start

```bash
python generate_pcap.py
python script.py -f test_traffic.pcap
```

### 2. Kill-Chain Storyline + Topology + Ground-Truth + Benchmark

```bash
pcap-gen list-storylines
pcap-gen list-evasions

pcap-gen generate \
  --storyline apt_intrusion \
  --topology corp_default \
  -o outputs/apt.pcap \
  --ground-truth outputs/apt_gt.json

pcap-gen benchmark --ground-truth outputs/apt_gt.json -f outputs/apt.pcap
pcap-gen benchmark --ground-truth outputs/apt_gt.json --eve-json /path/to/eve.json
```

### 3. Adversarial Evasion Testing

```bash
pcap-gen generate \
  -s large_packets \
  --evasion fragmentation \
  --count 10 \
  -o outputs/evasion_frag.pcap

pcap-gen analyze -f outputs/evasion_frag.pcap --format markdown
```

### 4. Real PCAP Anonymization & Surgical Injection

```bash
# Anonymize a real PCAP (and mask L7 payloads)
pcap-gen sanitize -i real_capture.pcap -o outputs/clean.pcap --scrub-payload

# Inject an attack storyline into clean background traffic
pcap-gen inject \
  -b outputs/clean.pcap \
  --storyline ransomware_prep \
  -o outputs/hybrid.pcap \
  --ground-truth outputs/hybrid_gt.json
```

### 5. Export Suricata / Sigma / Wireshark Rules

```bash
pcap-gen export-rules -f outputs/apt.pcap --format suricata -o outputs/local.rules
pcap-gen export-rules -f outputs/apt.pcap --format sigma -o outputs/sigma_rules.yml
pcap-gen export-rules -f outputs/apt.pcap --format wireshark
```

### 6. SOC / Blue Team CTF Challenge Kit

```bash
pcap-gen ctf -o outputs/soc_lab --storyline apt_intrusion --topology corp_default
pcap-gen verify-ctf --answer-key outputs/soc_lab/answer_key.json --answers my_answers.json
```

---

## 🧪 Development & Testing

```bash
ruff check src tests generate_pcap.py script.py
pytest -v
```

---

## ⚠️ Disclaimer

This tool is intended for educational, IDS testing, and SOC training purposes only. The generated files contain no exploit payloads, but mimic attack patterns—do not feed them into production monitoring systems without coordinating with your team.

---

## 🙏 Attribution

Originally forked from [VasylPopyk/pcap-test-generator](https://github.com/VasylPopyk/pcap-test-generator) and expanded with multi-stage kill-chain storylines, digital twin topology simulation, adversarial evasion testing, ground-truth benchmarking, PCAP sanitization/injection, rule exporting, and SOC CTF tooling.

---

## 🛡️ License

Open-source under the [MIT License](LICENSE).
