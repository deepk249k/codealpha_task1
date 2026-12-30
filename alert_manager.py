
import csv
import os
from datetime import datetime
from collections import Counter

# ==============================
# CONFIGURATION
# ==============================

LOG_FOLDER = "logs"

INPUT_FILE = os.path.join(
    LOG_FOLDER,
    "intrusion_alerts.txt"
)

OUTPUT_FILE = os.path.join(
    LOG_FOLDER,
    "managed_alerts.csv"
)

os.makedirs(LOG_FOLDER, exist_ok=True)

FIELDS = [
    "Timestamp",
    "Capture File",
    "Alert Type",
    "Severity",
    "Description"
]


# ==============================
# CLASSIFY ALERTS
# ==============================

def classify_alert(alert):

    alert_lower = alert.lower()

    if "syn flood" in alert_lower:

        return "SYN Flood", "HIGH"

    elif "port scan" in alert_lower:

        return "Port Scan", "MEDIUM"

    elif "suspicious ip" in alert_lower:

        return "Suspicious IP", "HIGH"

    else:

        return "Unknown Threat", "LOW"


# ==============================
# READ INTRUSION LOGS
# ==============================

def read_alerts():

    alerts = []

    detection_time = "Unknown"
    capture_file = "Unknown"

    if not os.path.exists(INPUT_FILE):

        print("Intrusion log not found!")

        return alerts

    with open(INPUT_FILE, "r", encoding="utf-8") as file:

        for line in file:

            line = line.strip()

            if line.startswith("Detection Time:"):

                detection_time = line.replace(
                    "Detection Time:", ""
                ).strip()

            elif line.startswith("Capture File:"):

                capture_file = line.replace(
                    "Capture File:", ""
                ).strip()

            elif line.startswith("[ALERT]"):

                alert = line.replace(
                    "[ALERT]", ""
                ).strip()

                alert_type, severity = classify_alert(alert)

                alerts.append({

                    "Timestamp": detection_time,
                    "Capture File": capture_file,
                    "Alert Type": alert_type,
                    "Severity": severity,
                    "Description": alert

                })

    return alerts


# ==============================
# SAVE ALERTS TO CSV
# ==============================

def save_alerts(alerts):

    # Create CSV with headers if it doesn't exist
    file_exists = os.path.exists(OUTPUT_FILE)

    existing_alerts = set()

    if file_exists:

        with open(
            OUTPUT_FILE,
            "r",
            newline="",
            encoding="utf-8"
        ) as file:

            reader = csv.DictReader(file)

            for row in reader:

                existing_alerts.add((
                    row.get("Timestamp"),
                    row.get("Capture File"),
                    row.get("Description")
                ))

    new_alerts = []

    for alert in alerts:

        key = (
            alert["Timestamp"],
            alert["Capture File"],
            alert["Description"]
        )

        if key not in existing_alerts:

            new_alerts.append(alert)
            existing_alerts.add(key)

    with open(
        OUTPUT_FILE,
        "a",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=FIELDS
        )

        if not file_exists or os.path.getsize(OUTPUT_FILE) == 0:

            writer.writeheader()

        writer.writerows(new_alerts)

    return new_alerts


# ==============================
# ALERT MANAGEMENT
# ==============================

def manage_alerts():

    print("\n========================================")
    print("         ALERT MANAGEMENT SYSTEM")
    print("========================================")

    alerts = read_alerts()

    if not alerts:

        print("\nNo alerts available for management.")

        # Create CSV with headers even when empty
        if not os.path.exists(OUTPUT_FILE):

            with open(
                OUTPUT_FILE,
                "w",
                newline="",
                encoding="utf-8"
            ) as file:

                writer = csv.DictWriter(
                    file,
                    fieldnames=FIELDS
                )

                writer.writeheader()

        print("\nCSV file:", OUTPUT_FILE)

        return

    # Save only new records
    new_alerts = save_alerts(alerts)

    # Display all alerts from current detection log
    print("\n========== MANAGED ALERTS ==========")

    for alert in alerts:

        print("\nTimestamp :", alert["Timestamp"])
        print("Capture   :", alert["Capture File"])
        print("Type      :", alert["Alert Type"])
        print("Severity  :", alert["Severity"])
        print("Details   :", alert["Description"])

    # Calculate summary
    severity_count = Counter(
        alert["Severity"] for alert in alerts
    )

    type_count = Counter(
        alert["Alert Type"] for alert in alerts
    )

    print("\n========== ALERT SUMMARY ==========")

    print("Total Alerts :", len(alerts))

    print("HIGH Severity   :", severity_count["HIGH"])
    print("MEDIUM Severity :", severity_count["MEDIUM"])
    print("LOW Severity    :", severity_count["LOW"])

    print("\n========== THREAT CATEGORIES ==========")

    for alert_type, count in type_count.items():

        print(alert_type, ":", count)

    print("\nNew CSV Records Added:", len(new_alerts))

    print("\nManaged alerts saved to:", OUTPUT_FILE)

    print("\n========================================")
    print("       ALERT MANAGEMENT COMPLETED")
    print("========================================")


if __name__ == "__main__":
    manage_alerts()
