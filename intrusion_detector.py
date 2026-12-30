
from scapy.all import rdpcap, IP, IPv6, TCP
from collections import defaultdict
from datetime import datetime
import os
import glob

# ==============================
# CONFIGURATION
# ==============================

CAPTURE_FOLDER = "captures"
LOG_FOLDER = "logs"

PORT_SCAN_THRESHOLD = 20
SYN_FLOOD_THRESHOLD = 100
TIME_WINDOW = 10

SUSPICIOUS_IPS = [
    "203.0.113.10",
    "198.51.100.20"
]

# Create logs folder automatically
os.makedirs(LOG_FOLDER, exist_ok=True)

# Log file
LOG_FILE = os.path.join(LOG_FOLDER, "intrusion_alerts.txt")


# ==============================
# EXTRACT SOURCE IP
# ==============================

def get_ip(packet):

    if IP in packet:
        return packet[IP].src

    elif IPv6 in packet:
        return packet[IPv6].src

    return None


# ==============================
# INTRUSION DETECTION
# ==============================

def detect_intrusions():

    files = glob.glob(os.path.join(CAPTURE_FOLDER, "*.pcap"))

    if not files:
        print("No PCAP files found!")
        print("Run packet_capture.py first.")
        return

    # Select latest PCAP file
    latest_file = max(files, key=os.path.getmtime)

    print("\n========================================")
    print("       NETWORK INTRUSION DETECTION")
    print("========================================")

    print("\nAnalyzing:", latest_file)

    packets = rdpcap(latest_file)

    port_activity = defaultdict(set)
    syn_activity = defaultdict(int)

    alerts = []

    # ==============================
    # ANALYZE PACKETS
    # ==============================

    for packet in packets:

        source_ip = get_ip(packet)

        if source_ip is None:
            continue

        # Suspicious IP detection
        if source_ip in SUSPICIOUS_IPS:

            alerts.append(
                f"SUSPICIOUS IP DETECTED: {source_ip}"
            )

        if TCP not in packet:
            continue

        tcp = packet[TCP]

        # Time-based grouping
        packet_time = float(packet.time)
        time_window = int(packet_time // TIME_WINDOW)

        key = (source_ip, time_window)

        # Port scan tracking
        port_activity[key].add(tcp.dport)

        # TCP SYN detection without ACK
        flags = int(tcp.flags)

        if (flags & 0x02) and not (flags & 0x10):

            syn_activity[key] += 1

    # ==============================
    # PORT SCAN DETECTION
    # ==============================

    for key, ports in port_activity.items():

        source_ip, window = key

        if len(ports) > PORT_SCAN_THRESHOLD:

            alerts.append(
                f"PORT SCAN DETECTED: {source_ip} "
                f"accessed {len(ports)} different ports "
                f"within {TIME_WINDOW} seconds."
            )

    # ==============================
    # SYN FLOOD DETECTION
    # ==============================

    for key, count in syn_activity.items():

        source_ip, window = key

        if count > SYN_FLOOD_THRESHOLD:

            alerts.append(
                f"POSSIBLE SYN FLOOD: {source_ip} "
                f"sent {count} SYN packets "
                f"within {TIME_WINDOW} seconds."
            )

    # Remove duplicate alerts
    alerts = list(dict.fromkeys(alerts))

    # ==============================
    # DISPLAY RESULTS
    # ==============================

    detection_time = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    print("\n========== DETECTION RESULTS ==========")

    if alerts:

        for alert in alerts:
            print("[ALERT]", alert)

    else:

        print("No suspicious activity detected.")

    print("\nTotal Packets Analyzed:", len(packets))
    print("Total Alerts:", len(alerts))

    # ==============================
    # SAVE LOGS
    # ==============================

    with open(LOG_FILE, "a", encoding="utf-8") as file:

        file.write("\n\n========================================\n")
        file.write("Detection Time: " + detection_time + "\n")
        file.write("Capture File: " + latest_file + "\n")
        file.write("Total Packets: " + str(len(packets)) + "\n")
        file.write("Total Alerts: " + str(len(alerts)) + "\n")

        if alerts:

            for alert in alerts:
                file.write("[ALERT] " + alert + "\n")

        else:

            file.write("No suspicious activity detected.\n")

    print("\nLogs saved to:", LOG_FILE)

    print("\n========================================")
    print("       DETECTION COMPLETED")
    print("========================================")


if __name__ == "__main__":
    detect_intrusions()
