
import tkinter as tk
from tkinter import ttk, messagebox
import subprocess
import threading
import csv
import json
import os
import sys
import time

# ==========================================
# PROJECT PATHS
# ==========================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

VENV_PYTHON = os.path.join(
    BASE_DIR, "venv", "Scripts", "python.exe"
)

PYTHON = (
    VENV_PYTHON
    if os.path.exists(VENV_PYTHON)
    else sys.executable
)

CAPTURE_SCRIPT = os.path.join(BASE_DIR, "packet_capture.py")
DETECTOR_SCRIPT = os.path.join(BASE_DIR, "intrusion_detector.py")
ALERT_SCRIPT = os.path.join(BASE_DIR, "alert_manager.py")
FIREWALL_SCRIPT = os.path.join(BASE_DIR, "response_manager.py")

LOG_DIR = os.path.join(BASE_DIR, "logs")
CAPTURE_DIR = os.path.join(BASE_DIR, "captures")

ALERT_CSV = os.path.join(LOG_DIR, "managed_alerts.csv")
LIVE_LOG = os.path.join(LOG_DIR, "live_packets.jsonl")
STOP_FILE = os.path.join(LOG_DIR, "stop_capture.flag")

os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(CAPTURE_DIR, exist_ok=True)

capture_process = None
detection_running = False
live_log_position = 0
total_packets = 0

# ==========================================
# COLORS
# ==========================================

BG = "#101820"
CARD = "#1b2838"
ACCENT = "#00adb5"
WHITE = "#eeeeee"
GREEN = "#00c853"
RED = "#ff5252"
YELLOW = "#ffca28"

# ==========================================
# MAIN WINDOW
# ==========================================

root = tk.Tk()

root.title("Network Intrusion Detection System")
root.geometry("1250x850")
root.minsize(1000, 700)
root.configure(bg=BG)

# ==========================================
# STYLE
# ==========================================

style = ttk.Style()
style.theme_use("clam")

style.configure(
    "Treeview",
    background=CARD,
    foreground=WHITE,
    fieldbackground=CARD,
    rowheight=27
)

style.configure(
    "Treeview.Heading",
    background=ACCENT,
    foreground="black",
    font=("Arial", 9, "bold")
)

style.map(
    "Treeview",
    background=[("selected", "#34495e")]
)

# ==========================================
# HEADER
# ==========================================

header = tk.Frame(root, bg=BG)
header.pack(fill="x", pady=12)

tk.Label(
    header,
    text="NETWORK INTRUSION DETECTION SYSTEM",
    font=("Arial", 21, "bold"),
    bg=BG,
    fg=ACCENT
).pack()

tk.Label(
    header,
    text="Live Network Monitoring and Threat Detection",
    font=("Arial", 11),
    bg=BG,
    fg=WHITE
).pack(pady=4)

tk.Label(
    root,
    text="Python: " + PYTHON,
    font=("Arial", 8),
    bg=BG,
    fg="#aaaaaa"
).pack()

# ==========================================
# STATUS
# ==========================================

status_label = tk.Label(
    root,
    text="Status: Ready",
    font=("Arial", 11, "bold"),
    bg=BG,
    fg=GREEN
)

status_label.pack(pady=8)


def set_status(message, color=GREEN):

    status_label.config(
        text="Status: " + message,
        fg=color
    )


# ==========================================
# STATISTICS
# ==========================================

stats_frame = tk.Frame(root, bg=BG)
stats_frame.pack(fill="x", padx=20, pady=10)


def create_stat_card(parent, title, color):

    frame = tk.Frame(
        parent,
        bg=CARD,
        padx=15,
        pady=10
    )

    frame.pack(
        side="left",
        expand=True,
        fill="both",
        padx=7
    )

    tk.Label(
        frame,
        text=title,
        font=("Arial", 10, "bold"),
        bg=CARD,
        fg=WHITE
    ).pack()

    value = tk.Label(
        frame,
        text="0",
        font=("Arial", 23, "bold"),
        bg=CARD,
        fg=color
    )

    value.pack(pady=4)

    return value


total_packets_value = create_stat_card(
    stats_frame, "PACKETS CAPTURED", ACCENT
)

total_alerts_value = create_stat_card(
    stats_frame, "TOTAL ALERTS", WHITE
)

high_value = create_stat_card(
    stats_frame, "HIGH", RED
)

medium_value = create_stat_card(
    stats_frame, "MEDIUM", YELLOW
)

low_value = create_stat_card(
    stats_frame, "LOW", GREEN
)

# ==========================================
# SECTION TITLE
# ==========================================

def section_title(text):

    tk.Label(
        root,
        text=text,
        font=("Arial", 13, "bold"),
        bg=BG,
        fg=ACCENT
    ).pack(pady=(12, 5))


# ==========================================
# LIVE PACKET MONITOR
# ==========================================

section_title("LIVE PACKET MONITOR")

packet_frame = tk.Frame(root, bg=BG)

packet_frame.pack(
    fill="both",
    expand=True,
    padx=18,
    pady=5
)

packet_columns = (
    "Time",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Source Port",
    "Destination Port",
    "Size"
)

packet_tree = ttk.Treeview(
    packet_frame,
    columns=packet_columns,
    show="headings",
    height=9
)

packet_widths = {
    "Time": 145,
    "Source IP": 150,
    "Destination IP": 150,
    "Protocol": 80,
    "Source Port": 90,
    "Destination Port": 110,
    "Size": 90
}

for column in packet_columns:

    packet_tree.heading(column, text=column)

    packet_tree.column(
        column,
        width=packet_widths[column],
        anchor="center"
    )

packet_scroll = ttk.Scrollbar(
    packet_frame,
    orient="vertical",
    command=packet_tree.yview
)

packet_tree.configure(
    yscrollcommand=packet_scroll.set
)

packet_tree.pack(side="left", fill="both", expand=True)
packet_scroll.pack(side="right", fill="y")

# ==========================================
# LIVE PACKET READER
# ==========================================

def update_live_packets():

    global live_log_position
    global total_packets

    try:

        if os.path.exists(LIVE_LOG):

            current_size = os.path.getsize(LIVE_LOG)

            # Handle a newly started capture or truncated log
            if current_size < live_log_position:
                live_log_position = 0
                total_packets = 0

                for item in packet_tree.get_children():
                    packet_tree.delete(item)

            with open(
                LIVE_LOG,
                "r",
                encoding="utf-8"
            ) as file:

                file.seek(live_log_position)

                for line in file:

                    try:

                        packet = json.loads(line)

                        packet_tree.insert(
                            "",
                            "end",
                            values=(
                                packet.get("timestamp", ""),
                                packet.get("source_ip", ""),
                                packet.get("destination_ip", ""),
                                packet.get("protocol", ""),
                                packet.get("source_port", "-"),
                                packet.get("destination_port", "-"),
                                str(packet.get("size", 0)) + " bytes"
                            )
                        )

                        total_packets += 1

                    except json.JSONDecodeError:
                        continue

                live_log_position = file.tell()

            # Keep the latest 300 packet rows
            rows = packet_tree.get_children()

            while len(rows) > 300:

                packet_tree.delete(rows[0])
                rows = packet_tree.get_children()

            if rows:
                packet_tree.see(rows[-1])

            total_packets_value.config(
                text=str(total_packets)
            )

    except Exception as error:

        print("Live packet update error:", error)

    root.after(500, update_live_packets)


# ==========================================
# ALERT MONITOR
# ==========================================

section_title("INTRUSION ALERTS")

alert_frame = tk.Frame(root, bg=BG)

alert_frame.pack(
    fill="both",
    expand=True,
    padx=18,
    pady=5
)

alert_columns = (
    "Timestamp",
    "Capture File",
    "Alert Type",
    "Severity",
    "Description"
)

alert_tree = ttk.Treeview(
    alert_frame,
    columns=alert_columns,
    show="headings",
    height=6
)

for column in alert_columns:

    alert_tree.heading(column, text=column)

    alert_tree.column(
        column,
        width=170,
        anchor="center"
    )

alert_tree.column("Description", width=350)

alert_scroll = ttk.Scrollbar(
    alert_frame,
    orient="vertical",
    command=alert_tree.yview
)

alert_tree.configure(
    yscrollcommand=alert_scroll.set
)

alert_tree.pack(side="left", fill="both", expand=True)
alert_scroll.pack(side="right", fill="y")

# ==========================================
# REFRESH ALERTS
# ==========================================

def refresh_dashboard():

    total = 0
    high = 0
    medium = 0
    low = 0

    for item in alert_tree.get_children():
        alert_tree.delete(item)

    if not os.path.exists(ALERT_CSV):

        total_alerts_value.config(text="0")
        high_value.config(text="0")
        medium_value.config(text="0")
        low_value.config(text="0")

        return

    try:

        with open(
            ALERT_CSV,
            "r",
            newline="",
            encoding="utf-8"
        ) as file:

            reader = csv.DictReader(file)

            for row in reader:

                total += 1

                severity = row.get("Severity", "").upper()

                if severity == "HIGH":
                    high += 1

                elif severity == "MEDIUM":
                    medium += 1

                elif severity == "LOW":
                    low += 1

                alert_tree.insert(
                    "",
                    "end",
                    values=(
                        row.get("Timestamp", ""),
                        row.get("Capture File", ""),
                        row.get("Alert Type", ""),
                        row.get("Severity", ""),
                        row.get("Description", "")
                    )
                )

        total_alerts_value.config(text=str(total))
        high_value.config(text=str(high))
        medium_value.config(text=str(medium))
        low_value.config(text=str(low))

    except Exception as error:

        messagebox.showerror(
            "Alert Refresh Error",
            str(error)
        )


# ==========================================
# CHECK FILES
# ==========================================

def check_scripts():

    required = [
        CAPTURE_SCRIPT,
        DETECTOR_SCRIPT,
        ALERT_SCRIPT,
        FIREWALL_SCRIPT
    ]

    missing = [
        path for path in required
        if not os.path.isfile(path)
    ]

    if missing:

        messagebox.showerror(
            "Missing Files",
            "\n".join(missing)
        )

        return False

    return True


# ==========================================
# CHECK SCAPY
# ==========================================

def check_scapy():

    try:

        result = subprocess.run(
            [
                PYTHON,
                "-c",
                "from scapy.all import sniff; print('Scapy OK')"
            ],
            cwd=BASE_DIR,
            capture_output=True,
            text=True,
            timeout=15
        )

        if result.returncode == 0:
            return True

        messagebox.showerror(
            "Scapy Error",
            "Scapy is not installed in:\n\n"
            + PYTHON
            + "\n\n"
            + result.stderr
        )

        return False

    except Exception as error:

        messagebox.showerror(
            "Python Error",
            str(error)
        )

        return False


# ==========================================
# START CAPTURE
# ==========================================

def start_capture():

    global capture_process
    global live_log_position
    global total_packets

    if capture_process is not None and capture_process.poll() is None:

        messagebox.showinfo(
            "Capture",
            "Capture is already running."
        )

        return

    if not check_scripts():
        return

    if not check_scapy():
        return

    try:

        if os.path.exists(STOP_FILE):
            os.remove(STOP_FILE)

        live_log_position = 0
        total_packets = 0

        for item in packet_tree.get_children():
            packet_tree.delete(item)

        total_packets_value.config(text="0")

        capture_process = subprocess.Popen(
            [PYTHON, "-u", CAPTURE_SCRIPT],
            cwd=BASE_DIR,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        set_status("Live Packet Capture Running", GREEN)

    except Exception as error:

        capture_process = None

        messagebox.showerror(
            "Capture Error",
            str(error)
        )


# ==========================================
# STOP CAPTURE
# ==========================================

def stop_capture():

    global capture_process

    if capture_process is None or capture_process.poll() is not None:

        capture_process = None

        set_status("Capture is not running", YELLOW)

        messagebox.showinfo(
            "Capture",
            "No active capture process."
        )

        return

    try:

        # Signal the capture script to stop gracefully
        with open(STOP_FILE, "w", encoding="utf-8") as file:
            file.write("STOP")

        try:

            capture_process.wait(timeout=8)

        except subprocess.TimeoutExpired:

            capture_process.terminate()

            try:
                capture_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                capture_process.kill()
                capture_process.wait()

        capture_process = None

        set_status("Packet Capture Stopped", YELLOW)

    except Exception as error:

        messagebox.showerror(
            "Stop Error",
            str(error)
        )


# ==========================================
# DETECTION
# ==========================================

def detection_worker():

    try:

        detector = subprocess.run(
            [PYTHON, DETECTOR_SCRIPT],
            cwd=BASE_DIR,
            capture_output=True,
            text=True
        )

        if detector.returncode != 0:

            raise RuntimeError(
                detector.stderr or detector.stdout
            )

        alerts = subprocess.run(
            [PYTHON, ALERT_SCRIPT],
            cwd=BASE_DIR,
            capture_output=True,
            text=True
        )

        if alerts.returncode != 0:

            raise RuntimeError(
                alerts.stderr or alerts.stdout
            )

        root.after(0, detection_success)

    except Exception as error:

        root.after(
            0,
            lambda err=str(error): detection_error(err)
        )


def run_detection():

    global detection_running

    if detection_running:

        messagebox.showinfo(
            "Detection",
            "Detection is already running."
        )

        return

    if not check_scripts():
        return

    detection_running = True

    set_status("Analyzing Captured Packets...", YELLOW)

    threading.Thread(
        target=detection_worker,
        daemon=True
    ).start()


def detection_success():

    global detection_running

    detection_running = False

    set_status("Detection Completed", GREEN)

    refresh_dashboard()

    messagebox.showinfo(
        "Detection",
        "Detection and alert management completed."
    )


def detection_error(error):

    global detection_running

    detection_running = False

    set_status("Detection Failed", RED)

    messagebox.showerror(
        "Detection Error",
        error
    )


# ==========================================
# FIREWALL MANAGER
# ==========================================

def open_firewall():

    if not os.path.isfile(FIREWALL_SCRIPT):

        messagebox.showerror(
            "Firewall",
            "response_manager.py not found."
        )

        return

    try:

        subprocess.Popen(
            [PYTHON, FIREWALL_SCRIPT],
            cwd=BASE_DIR,
            creationflags=subprocess.CREATE_NEW_CONSOLE
        )

    except Exception as error:

        messagebox.showerror(
            "Firewall Error",
            str(error)
        )


# ==========================================
# BUTTONS
# ==========================================

button_frame = tk.Frame(root, bg=BG)
button_frame.pack(pady=12)


def create_button(parent, text, command, color):

    return tk.Button(
        parent,
        text=text,
        command=command,
        font=("Arial", 10, "bold"),
        bg=color,
        fg="black",
        activebackground=WHITE,
        relief="flat",
        padx=14,
        pady=9,
        cursor="hand2"
    )


create_button(
    button_frame,
    "START CAPTURE",
    start_capture,
    GREEN
).pack(side="left", padx=5)

create_button(
    button_frame,
    "STOP CAPTURE",
    stop_capture,
    RED
).pack(side="left", padx=5)

create_button(
    button_frame,
    "RUN DETECTION",
    run_detection,
    ACCENT
).pack(side="left", padx=5)

create_button(
    button_frame,
    "FIREWALL MANAGER",
    open_firewall,
    YELLOW
).pack(side="left", padx=5)

create_button(
    button_frame,
    "REFRESH ALERTS",
    refresh_dashboard,
    WHITE
).pack(side="left", padx=5)


# ==========================================
# WINDOW CLOSE
# ==========================================

def on_close():

    global capture_process

    if capture_process is not None and capture_process.poll() is None:

        answer = messagebox.askyesno(
            "Exit",
            "Packet capture is running. Stop capture and exit?"
        )

        if not answer:
            return

        try:

            with open(STOP_FILE, "w", encoding="utf-8") as file:
                file.write("STOP")

            capture_process.wait(timeout=8)

        except Exception:

            capture_process.terminate()

    root.destroy()


# ==========================================
# INITIALIZE
# ==========================================

refresh_dashboard()

update_live_packets()

root.protocol("WM_DELETE_WINDOW", on_close)

root.mainloop()
