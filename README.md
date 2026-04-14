#  Log Anomaly Detection Engine (Linux SOC Lab)

## Overview
This project is a Python-based log anomaly detection engine designed to analyze Linux authentication logs and detect suspicious activities such as brute-force attacks.

It simulates real-world SOC (Security Operations Center) workflows by parsing system logs, identifying attack patterns, and generating structured alerts.

---

##  Objectives
- Detect SSH brute-force attacks
- Identify burst (automated) attack behavior
- Monitor suspicious login attempts
- Generate machine-readable alerts (JSON)

---

## Lab Setup

- **Victim Machine:** Ubuntu 24.04 (Host)
- **Attacker Machine:** Kali Linux (VirtualBox)
- **Network:** Host-only (isolated lab)
- **Attack Tool:** Hydra (SSH brute-force simulation)

---

## Features

### 🔹 1. Log Parsing
- Reads `/var/log/auth.log`
- Extracts IP addresses and timestamps

### 🔹 2. Brute Force Detection
- Detects repeated failed login attempts
- Threshold-based detection (>5 attempts)

### 🔹 3. Burst Attack Detection (Behavioral Analysis)
- Detects rapid login attempts within seconds
- Identifies automated attacks (e.g., Hydra)

### 🔹 4. Invalid User Detection
- Flags suspicious login attempts with non-existent usernames

### 🔹 5. First-Time IP Detection
- Identifies new IP addresses interacting with the system

### 🔹 6. Structured Alert Output
- Generates alerts in JSON format
- Includes severity levels (HIGH, CRITICAL)

---

## Example Alert

```json
{
  "type": "Burst Attack Detected",
  "severity": "CRITICAL",
  "ip": "192.168.56.102",
  "attempts": 5,
  "duration_seconds": 2.88
}
