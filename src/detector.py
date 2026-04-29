import re
import time
import subprocess
from collections import defaultdict
from src.blocker import block_ip
from src.logger import log_alert
from src.config_loader import load_config

config = load_config()

THRESHOLD = config["threshold"]
TIME_WINDOW = config["time_window"]
WHITELIST = config["whitelist"]

failed_attempts = defaultdict(list)
blocked_ips = set()

def monitor():
    print("[INFO] Monitoring SSH logs...")

    process = subprocess.Popen(
        ["journalctl", "-u", "ssh", "-f"],
        stdout=subprocess.PIPE,
        text=True
    )

    for line in process.stdout:
        if "Failed password" in line:
            match = re.search(r'from (\d+\.\d+\.\d+\.\d+)', line)

            if not match:
                continue

            ip = match.group(1)

            if ip in WHITELIST:
                continue

            now = time.time()
            failed_attempts[ip].append(now)

            # Keep recent attempts only
            failed_attempts[ip] = [
                t for t in failed_attempts[ip]
                if now - t <= TIME_WINDOW
            ]

            if len(failed_attempts[ip]) >= THRESHOLD:
                if ip not in blocked_ips:
                    print(f"[ALERT] Brute force detected: {ip}")
                    log_alert(f"Blocked IP: {ip}")
                    block_ip(ip)
                    blocked_ips.add(ip)
