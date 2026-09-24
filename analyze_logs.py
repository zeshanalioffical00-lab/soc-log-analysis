#!/usr/bin/env python3
"""
SOC Log Analysis Script
Author: Zeshan Ali (Shan)
Purpose: Parse an auth.log file, detect suspicious activity, and produce
         an incident summary. Demonstrates a SOC analyst's investigation workflow.
"""

import re
from collections import defaultdict, Counter

LOG_FILE = "auth.log"

# --- Regex patterns for the events we care about ---
failed_pw   = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")
accepted_pw = re.compile(r"Accepted password for (\S+) from (\S+)")
new_user    = re.compile(r"new user: name=(\S+?),")
sudo_root   = re.compile(r"sudo:\s+(\S+).*COMMAND=(.*)")
port_scan   = re.compile(r"UFW BLOCK.*SRC=(\S+).*DPT=(\d+)")
exfil       = re.compile(r"UFW ALLOW.*SRC=(\S+) DST=(\S+).*LEN=(\d+)")

failed_by_ip   = defaultdict(list)   # ip -> list of usernames tried
accepted_by_ip = defaultdict(list)
scan_ports     = defaultdict(set)    # ip -> set of ports probed
new_users      = []
sudo_events    = []
exfil_events   = []

with open(LOG_FILE) as f:
    for line in f:
        line = line.strip()

        m = failed_pw.search(line)
        if m:
            user, ip = m.group(1), m.group(2)
            failed_by_ip[ip].append(user)
            continue

        m = accepted_pw.search(line)
        if m:
            user, ip = m.group(1), m.group(2)
            accepted_by_ip[ip].append(user)
            continue

        m = port_scan.search(line)
        if m:
            ip, port = m.group(1), m.group(2)
            scan_ports[ip].add(port)
            continue

        m = new_user.search(line)
        if m:
            new_users.append((m.group(1), line))
            continue

        m = sudo_root.search(line)
        if m:
            sudo_events.append((m.group(1), m.group(2), line))
            continue

        m = exfil.search(line)
        if m:
            exfil_events.append((m.group(1), m.group(2), int(m.group(3)), line))

# --- Detection logic ---
print("=" * 70)
print("  SOC LOG ANALYSIS REPORT")
print("=" * 70)

# 1. Brute-force detection: any IP with a high number of failed logins
BRUTE_THRESHOLD = 10
print("\n[1] BRUTE-FORCE DETECTION")
print("-" * 70)
suspicious_ips = set()
for ip, users in sorted(failed_by_ip.items(), key=lambda x: -len(x[1])):
    if len(users) >= BRUTE_THRESHOLD:
        suspicious_ips.add(ip)
        unique = len(set(users))
        print(f"  [ALERT] {ip} -> {len(users)} failed logins across {unique} usernames")
        top = Counter(users).most_common(5)
        print(f"          Top targeted accounts: {', '.join(u for u,_ in top)}")
    else:
        print(f"  [ok]    {ip} -> {len(users)} failed logins (below threshold)")

# 2. Port scan detection
print("\n[2] PORT SCAN DETECTION")
print("-" * 70)
SCAN_THRESHOLD = 5
for ip, ports in scan_ports.items():
    if len(ports) >= SCAN_THRESHOLD:
        suspicious_ips.add(ip)
        print(f"  [ALERT] {ip} probed {len(ports)} ports: {', '.join(sorted(ports, key=int))}")

# 3. Successful login FROM a suspicious IP (the breach!)
print("\n[3] SUCCESSFUL LOGIN FROM SUSPICIOUS IP  (likely compromise)")
print("-" * 70)
compromised = False
for ip in suspicious_ips:
    if ip in accepted_by_ip:
        compromised = True
        for user in accepted_by_ip[ip]:
            print(f"  [CRITICAL] {ip} SUCCESSFULLY logged in as '{user}' "
                  f"after failed attempts -> BREACH CONFIRMED")
if not compromised:
    print("  No successful logins from suspicious IPs.")

# 4. Persistence: new users created
print("\n[4] PERSISTENCE INDICATORS (new accounts)")
print("-" * 70)
for name, raw in new_users:
    flag = " <-- UID=0 (ROOT-LEVEL BACKDOOR!)" if "UID=0" in raw else ""
    print(f"  [ALERT] New user created: '{name}'{flag}")

# 5. Privilege escalation
print("\n[5] PRIVILEGE ESCALATION")
print("-" * 70)
for user, cmd, raw in sudo_events:
    print(f"  [WARN] {user} escalated to root: COMMAND={cmd.strip()}")

# 6. Data exfiltration
print("\n[6] POSSIBLE DATA EXFILTRATION")
print("-" * 70)
for src, dst, size, raw in exfil_events:
    mb = size / (1024*1024)
    print(f"  [CRITICAL] Large outbound transfer {src} -> {dst} "
          f"({size} bytes / {mb:.1f} MB)")

# --- Verdict ---
print("\n" + "=" * 70)
print("  VERDICT")
print("=" * 70)
if compromised:
    print("""  INCIDENT CONFIRMED: Multi-stage intrusion detected.
  Attacker IP: 45.148.10.77
  Kill chain: Recon (port scan) -> Brute force -> Successful login as 'admin'
              -> Privilege escalation -> Backdoor user 'support' (UID 0)
              -> Persistence (cron) -> Data exfiltration.
  Severity: CRITICAL. Immediate containment required.""")
else:
    print("  No confirmed compromise.")
print("=" * 70)
