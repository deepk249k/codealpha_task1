
from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP
from collections import Counter
import os
import glob

# Folder containing captured packets
CAPTURE_FOLDER = "captures"


def analyze_packets():

    # Find all PCAP files
    files = glob.glob(os.path.join(CAPTURE_FOLDER, "*.pcap"))

    if not files:
        print("No PCAP files found!")
        print("Run packet_capture.py first.")
        return

    # Select latest capture file
    latest_file = max(files, key=os.path.getmtime)

    print("\n========================================")
    print("       NETWORK PACKET ANALYZER")
    print("========================================")

    print("\nAnalyzing file:", latest_file)

    # Read captured packets
    packets = rdpcap(latest_file)

    # Counters
    protocol_count = Counter()
    source_ips = Counter()
    destination_ips = Counter()
    destination_ports = Counter()

    total_size = 0
    tcp_count = 0
    udp_count = 0
    icmp_count = 0
    other_count = 0

    # Analyze every packet
    for packet in packets:

        total_size += len(packet)

        source_ip = None
        destination_ip = None

        # Extract IP addresses
        if IP in packet:
            source_ip = packet[IP].src
            destination_ip = packet[IP].dst

        elif IPv6 in packet:
            source_ip = packet[IPv6].src
            destination_ip = packet[IPv6].dst

        if source_ip:
            source_ips[source_ip] += 1

        if destination_ip:
            destination_ips[destination_ip] += 1

        # Identify protocols
        if TCP in packet:
            protocol_count["TCP"] += 1
            tcp_count += 1
            destination_ports[packet[TCP].dport] += 1

        elif UDP in packet:
            protocol_count["UDP"] += 1
            udp_count += 1
            destination_ports[packet[UDP].dport] += 1

        elif ICMP in packet:
            protocol_count["ICMP"] += 1
            icmp_count += 1

        else:
            protocol_count["OTHER"] += 1
            other_count += 1

    # Display general statistics
    print("\n========== GENERAL STATISTICS ==========")

    print("Total Packets       :", len(packets))
    print("Total Data          :", total_size, "bytes")
    print("Unique Source IPs   :", len(source_ips))
    print("Unique Destination IPs:", len(destination_ips))

    # Protocol statistics
    print("\n========== PROTOCOL STATISTICS ==========")

    print("TCP Packets  :", tcp_count)
    print("UDP Packets  :", udp_count)
    print("ICMP Packets :", icmp_count)
    print("Other        :", other_count)

    # Top source IPs
    print("\n========== TOP SOURCE IPs ==========")

    for ip, count in source_ips.most_common(10):
        print(ip, ":", count, "packets")

    # Top destination IPs
    print("\n========== TOP DESTINATION IPs ==========")

    for ip, count in destination_ips.most_common(10):
        print(ip, ":", count, "packets")

    # Frequently accessed ports
    print("\n========== TOP DESTINATION PORTS ==========")

    for port, count in destination_ports.most_common(10):
        print("Port", port, ":", count, "packets")

    # Protocol distribution
    print("\n========== PROTOCOL DISTRIBUTION ==========")

    for protocol, count in protocol_count.items():
        percentage = (count / len(packets)) * 100
        print(protocol, ":", round(percentage, 2), "%")

    print("\n========================================")
    print("       ANALYSIS COMPLETED")
    print("========================================")


if __name__ == "__main__":
    analyze_packets()
