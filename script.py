import argparse
from collections import Counter, defaultdict
from scapy.all import DNS, ICMP, IP, TCP, UDP, rdpcap


def parse_arguments():
  parser = argparse.ArgumentParser(
      description=(
          "Advanced PCAP Statistics Extractor & 10-Scenario Anomaly Detector"
      )
  )
  parser.add_argument(
      "-f", "--file", required=True, help="Path to the .pcap file to analyze"
  )
  return parser.parse_args()


def analyze_pcap(pcap_path):
  print(f"[*] Reading PCAP file: {pcap_path}...")
  try:
    packets = rdpcap(pcap_path)
  except Exception as e:
    print(f"[-] Error reading PCAP file: {e}")
    return

  total_packets = len(packets)
  print(f"[+] Total packets loaded: {total_packets}\n")

  if total_packets == 0:
    print("[-] The PCAP file is empty.")
    return

  # Statistics counters
  ip_counter = Counter()
  port_counter = Counter()
  protocol_counter = Counter()

  # Advanced heuristic trackers
  ip_to_ports = defaultdict(set)
  syn_packets_count = Counter()
  total_packets_per_ip = Counter()
  ssh_rdp_attempts = Counter()
  icmp_counter = Counter()
  dns_query_counter = Counter()
  large_packets_count = 0

  # Packet parsing loop
  for pkt in packets:
    # Check for large packets (> 1500 bytes - potential data exfiltration)
    if len(pkt) > 1500:
      large_packets_count += 1

    if IP in pkt:
      src_ip = pkt[IP].src
      dst_ip = pkt[IP].dst
      ip_counter[src_ip] += 1
      ip_counter[dst_ip] += 1
      total_packets_per_ip[src_ip] += 1

      # ICMP tracking (Ping Sweep / Flood)
      if ICMP in pkt:
        protocol_counter["ICMP"] += 1
        icmp_counter[src_ip] += 1

      # TCP tracking
      elif TCP in pkt:
        protocol_counter["TCP"] += 1
        dport = pkt[TCP].dport
        sport = pkt[TCP].sport
        port_counter[dport] += 1
        ip_to_ports[src_ip].add(dport)

        # Check for TCP SYN flags (SYN flood detection)
        if pkt[TCP].flags == 2:  # SYN flag
          syn_packets_count[src_ip] += 1

        # SSH (22) or RDP (3389) brute-force attempts
        if dport in [22, 3389]:
          ssh_rdp_attempts[src_ip] += 1

      # UDP tracking
      elif UDP in pkt:
        protocol_counter["UDP"] += 1
        dport = pkt[UDP].dport
        port_counter[dport] += 1
        ip_to_ports[src_ip].add(dport)

        # DNS tracking
        if DNS in pkt and pkt[DNS].qd:
          dns_query_counter[src_ip] += 1
      else:
        protocol_counter["Other"] += 1

  # --- GENERAL STATISTICS OUTPUT ---
  print("=" * 50)
  print("[+] TOP 5 IP ADDRESSES (Traffic Volume):")
  for ip, count in ip_counter.most_common(5):
    print(f"    {ip}: {count} interactions")

  print("\n[+] TOP 5 DESTINATION PORTS:")
  for port, count in port_counter.most_common(5):
    print(f"    Port {port}: {count} packets")
  print("=" * 50)

  # --- 10-SCENARIO ANOMALY DETECTION REPORT ---
  print("\n[!] 10-SCENARIO ANOMALY DETECTION REPORT:")
  anomalies_detected = 0

  # 1. DDoS / High volume from a single IP (>40% of total traffic)
  for ip, count in total_packets_per_ip.items():
    if total_packets > 20 and (count / total_packets) > 0.4:
      print(
          f"  [1. High Volume / Potential DDoS] IP {ip} generated"
          f" {int((count/total_packets)*100)}% of all traffic."
      )
      anomalies_detected += 1

  # 2. Port Scanning - single IP targeting > 10 unique ports
  for ip, ports in ip_to_ports.items():
    if len(ports) > 10:
      print(
          f"  [2. Port Scanning Detected] IP {ip} targeted {len(ports)}"
          " unique ports."
      )
      anomalies_detected += 1

  # 3. SYN Flood - high volume of SYN packets without handshake completion
  for ip, syn_count in syn_packets_count.items():
    if syn_count > 50:
      print(
          f"  [3. Potential SYN Flood] IP {ip} sent {syn_count} SYN packets."
      )
      anomalies_detected += 1

  # 4. Brute-Force Activity - high request rate on SSH (22) or RDP (3389)
  for ip, attempts in ssh_rdp_attempts.items():
    if attempts > 15:
      print(
          f"  [4. Brute-Force Activity] IP {ip} made {attempts} connection"
          " attempts to SSH/RDP."
      )
      anomalies_detected += 1

  # 5. ICMP Flood / Ping Sweep
  for ip, icmp_count in icmp_counter.items():
    if icmp_count > 30:
      print(
          f"  [5. ICMP Flood / Ping Sweep] IP {ip} sent {icmp_count} ICMP"
          " packets."
      )
      anomalies_detected += 1

  # 6. High DNS Volume / Potential Tunneling
  for ip, dns_count in dns_query_counter.items():
    if dns_count > 40:
      print(
          f"  [6. High DNS Volume / Potential Tunneling] IP {ip} made"
          f" {dns_count} DNS queries."
      )
      anomalies_detected += 1

  # 7. Legacy / Risky Port Activity (Telnet, FTP, SMB, etc.)
  legacy_ports = [21, 23, 445, 3389]
  for p in legacy_ports:
    if port_counter[p] > 10:
      print(
          f"  [7. Legacy / Risky Port Activity] Detected {port_counter[p]}"
          f" packets on risky port {p}."
      )
      anomalies_detected += 1

  # 8. Large Packets / Exfiltration Indicator (> 1500 bytes)
  if large_packets_count > 5:
    print(
        "  [8. Large Packets / Exfiltration Indicator] Found"
        f" {large_packets_count} packets larger than standard MTU (1500 bytes)."
    )
    anomalies_detected += 1

  # 9. UDP Traffic Spike (> 70% of total capture)
  udp_count = protocol_counter.get("UDP", 0)
  if total_packets > 20 and (udp_count / total_packets) > 0.7:
    print(
        "  [9. UDP Traffic Spike] UDP traffic constitutes"
        f" {int((udp_count/total_packets)*100)}% of total capture."
    )
    anomalies_detected += 1

  # 10. Distributed Activity / Botnet Signal (High ratio of unique source IPs)
  if len(total_packets_per_ip) > 50 and total_packets < len(
      total_packets_per_ip
  ) * 2:
    print(
        "  [10. Distributed Activity / Botnet Signal] High ratio of unique"
        f" source IPs ({len(total_packets_per_ip)}) relative to total packets."
    )
    anomalies_detected += 1

  if anomalies_detected == 0:
    print("  [-] No network anomalies matched the 10 heuristics.")
  else:
    print(f"\n[!] Total anomaly indicators triggered: {anomalies_detected}")
  print("=" * 50)


if __name__ == "__main__":
  args = parse_arguments()
  analyze_pcap(args.file)