import re
from collections import defaultdict
import json
from datetime import datetime

known_ips = set()

log_file = "/var/log/auth.log"

failed_attempts = defaultdict(int)
ip_timestamps = defaultdict(list)
invalid_users = defaultdict(int)

invalid_pattern = re.compile(r"Invalid user .* from (\d+\.\d+\.\d+\.\d+)")

pattern = re.compile(r"Failed password for .* from (\d+\.\d+\.\d+\.\d+)")

def detect_burst(ip, timestamps):
    timestamps.sort()
    for i in range(len(timestamps)):
        for j in range(i + 1, len(timestamps)):
            delta = (timestamps[j] - timestamps[i]).total_seconds()
            if delta <= 5:  # 5 seconds window
                attempts = j - i + 1
                if attempts >= 5:
                    return True, attempts, delta
    return False, 0, 0

with open(log_file, "r") as file:
    for line in file:

        # -------- Failed Password Detection --------
        match = pattern.search(line)
        if match:
            ip = match.group(1)
            timestamp = datetime.fromisoformat(line.split()[0])

            if ip not in known_ips:
                print(f"[INFO] New IP detected: {ip}")
                known_ips.add(ip)

            failed_attempts[ip] += 1
            ip_timestamps[ip].append(timestamp)

        # -------- Invalid User Detection --------
        match_invalid = invalid_pattern.search(line)
        if match_invalid:
            ip = match_invalid.group(1)

            if ip not in known_ips:
                print(f"[INFO] New IP detected: {ip}")
                known_ips.add(ip)

            invalid_users[ip] += 1

alerts = []

THRESHOLD = 5

print("\n=== Failed Login Attempts by IP ===\n")

for ip, count in failed_attempts.items():
    print(f"{ip} --> {count} failed attempts")

for ip, count in invalid_users.items():
    if count > 2:
        print(f"[ALERT] Suspicious invalid user attempts from {ip} ({count} times)")

print("\n=== ALERTS ===\n")

for ip, count in failed_attempts.items():

    burst_detected, attempts, duration = detect_burst(ip, ip_timestamps[ip])
    
    if burst_detected:
        alert = {
            "type": "Burst Attack Detected",
            "severity": "CRITICAL",
            "ip": ip,
            "attempts": attempts,
            "duration_seconds": round(duration, 2)
        }

        alerts.append(alert)

        print(f"[CRITICAL] Burst attack detected from {ip} ({attempts} attempts in {duration:.2f} sec)")

    elif count > THRESHOLD:
        alert = {
            "type": "Brute Force Detected",
            "ip": ip,
            "attempts": count,
            "timestamps": ip_timestamps[ip],
            "severity": "HIGH"
        }

        alerts.append(alert)

        print(f"[ALERT] {ip} triggered brute-force detection ({count} attempts)")

with open("alerts.json", "w") as f:
    json.dump(alerts, f, indent=4)

print("\nAlerts saved to alerts.json")

