from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, PcapWriter, wrpcap


def generate_test_pcap():
  filename = "test_traffic.pcap"
  print(f"[*] Generating test PCAP file: {filename}...")
  packets = []

  # 1. DDoS / High Volume traffic from a single IP (192.168.1.100)
  for _ in range(30):
    packets.append(IP(src="192.168.1.100", dst="8.8.8.8") / TCP(dport=80))

  # 2. Port Scanning (IP 10.0.0.5 targets many unique ports)
  for port in range(1, 15):
    packets.append(IP(src="10.0.0.5", dst="192.168.1.1") / TCP(dport=port))

  # 3. SYN Flood (IP 192.168.1.50 sends many SYN packets)
  for _ in range(60):
    packets.append(
        IP(src="192.168.1.50", dst="192.168.1.1") / TCP(dport=80, flags="S")
    )

  # 4. Brute-Force SSH (IP 172.16.0.22 makes multiple attempts to port 22)
  for _ in range(20):
    packets.append(IP(src="172.16.0.22", dst="192.168.1.1") / TCP(dport=22))

  # 5. ICMP Flood / Ping Sweep (IP 10.10.10.10 sends many pings)
  for _ in range(35):
    packets.append(IP(src="10.10.10.10", dst="192.168.1.1") / ICMP())

  # 6. High DNS Volume / Tunneling simulation (IP 192.168.1.200)
  for _ in range(45):
    packets.append(
        IP(src="192.168.1.200", dst="8.8.8.8")
        / UDP(dport=53)
        / DNS(qd=DNSQR(qname="test.tunnel.com"))
    )

  # 7. Risky / Legacy Port Activity (Port 23 - Telnet)
  for _ in range(15):
    packets.append(IP(src="192.168.1.15", dst="192.168.1.1") / TCP(dport=23))

  # 8. Large Packets / Data Exfiltration (> 1500 bytes)
  large_payload = b"X" * 1600
  for _ in range(6):
    packets.append(
        IP(src="192.168.1.5", dst="8.8.8.8")
        / UDP(dport=443)
        / large_payload
    )

  # 9. UDP Traffic Spike (Lots of UDP packets)
  for _ in range(50):
    packets.append(
        IP(src="192.168.1.77", dst="192.168.1.1")
        / UDP(dport=1234)
        / b"UDP_STORM"
    )

  # 10. Distributed Activity / Botnet (Many unique source IPs)
  for i in range(60):
    src_ip = f"203.0.113.{i}"
    packets.append(IP(src=src_ip, dst="192.168.1.1") / TCP(dport=80))

  # Зберігаємо всі пакети у файл
  wrpcap(filename, packets)
  print(
      f"[+] Successfully generated {filename} with {len(packets)} test"
      " packets!"
  )
  print(
      "[+] You can now run your analyzer: python script.py -f"
      f" {filename}"
  )


if __name__ == "__main__":
  generate_test_pcap()