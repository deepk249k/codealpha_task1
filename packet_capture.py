
import os
import json
import time
from datetime import datetime

from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, PcapWriter

# ==========================================
# FOLDERS
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

CAPTURE_DIR = os.path.join(BASE_DIR, "captures")
LOG_DIR = os.path.join(BASE_DIR, "logs")

os.makedirs(CAPTURE_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)

LIVE_LOG = os.path.join(LOG_DIR, "live_packets.jsonl")
STOP_FILE = os.path.join(LOG_DIR, "stop_capture.flag")

# ==========================================
# PCAP FILE
# ==========================================

timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

pcap_file = os.path.join(
    CAPTURE_DIR,
    f"capture_{timestamp}.pcap"
)

writer = None
packet_count = 0

# ==========================================
# PACKET PROCESSING
# ==========================================

def process_packet(packet):

    global packet_count

    try:

        source_ip = "Unknown"
        destination_ip = "Unknown"

        source_port = "-"
        destination_port = "-"

        protocol = "OTHER"

        # IPv4
        if IP in packet:

            source_ip = packet[IP].src
            destination_ip = packet[IP].dst

        # IPv6
        elif IPv6 in packet:

            source_ip = packet[IPv6].src
            destination_ip = packet[IPv6].dst

        # TCP
        if TCP in packet:

            protocol = "TCP"
            source_port = packet[TCP].sport
            destination_port = packet[TCP].dport

        # UDP
        elif UDP in packet:

            protocol = "UDP"
            source_port = packet[UDP].sport
            destination_port = packet[UDP].dport

        # ICMP
        elif ICMP in packet:

            protocol = "ICMP"

        packet_size = len(packet)

        packet_time = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        packet_data = {
            "timestamp": packet_time,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "protocol": protocol,
            "source_port": source_port,
            "destination_port": destination_port,
            "size": packet_size
        }

        # Save packet in PCAP
        writer.write(packet)

        # Save packet details for GUI
        with open(
            LIVE_LOG,
            "a",
            encoding="utf-8"
        ) as file:

            file.write(json.dumps(packet_data) + "\n")
            file.flush()

        packet_count += 1

        print(
            f"[{packet_count}] "
            f"{source_ip} -> {destination_ip} "
            f"| {protocol} "
            f"| Size: {packet_size} bytes"
        )

    except Exception as error:

        print("Packet processing error:", error)


# ==========================================
# START CAPTURE
# ==========================================

def start_capture():

    global writer

    # Start a fresh live log for this capture session
    with open(LIVE_LOG, "w", encoding="utf-8") as file:
        pass

    writer = PcapWriter(
        pcap_file,
        append=False,
        sync=True
    )

    print("=" * 55)
    print("NETWORK IDS - PACKET CAPTURE STARTED")
    print("=" * 55)

    print("PCAP File:", pcap_file)
    print("Live Log:", LIVE_LOG)
    print("Press Stop Capture in the dashboard to stop.")
    print("=" * 55)

    try:

        while not os.path.exists(STOP_FILE):

            sniff(
                prn=process_packet,
                store=False,
                timeout=1
            )

    except KeyboardInterrupt:

        print("\nCapture interrupted.")

    except Exception as error:

        print("Capture error:", error)

    finally:

        if writer is not None:

            writer.close()
            writer = None

        print("\nPacket capture stopped.")
        print("Total packets captured:", packet_count)
        print("Saved PCAP:", pcap_file)


# ==========================================
# MAIN
# ==========================================

if __name__ == "__main__":

    try:
        start_capture()

    finally:

        if writer is not None:
            writer.close()
