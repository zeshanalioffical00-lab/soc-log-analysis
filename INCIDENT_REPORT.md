# Security Incident Report — Unauthorized Access to web-prod-01

**Analyst:** Zeshan Ali
**Date of analysis:** 2026-09-21
**Incident ID:** INC-2026-0921-01
**Classification:** CRITICAL — Confirmed intrusion with data exfiltration
**Affected host:** web-prod-01 (10.0.1.10)
**Data source:** `/var/log/auth.log` (166 events)

---

## 1. Executive Summary

On 2026-09-21, automated log analysis of the production web server `web-prod-01`
identified a **confirmed multi-stage intrusion** originating from a single
external IP address, **45.148.10.77**. The attacker performed reconnaissance,
successfully brute-forced the `admin` account, escalated to root, established
persistence via a hidden root-level backdoor account and a cron job, and
exfiltrated approximately 1 MB of data to an external host.

This is a **CRITICAL** incident. The host should be isolated and treated as
fully compromised.

---

## 2. Timeline of Events (MITRE ATT&CK mapped)

| Time (approx.) | Event | MITRE Tactic |
|----------------|-------|--------------|
| 09:12 | Port scan of 9 common service ports from 45.148.10.77 | TA0043 Reconnaissance (T1595) |
| 09:25 | 48 failed SSH logins across 8 usernames (root, admin, oracle…) | TA0006 Credential Access — Brute Force (T1110) |
| 09:31 | **Successful SSH login as `admin`** from 45.148.10.77 | TA0001 Initial Access (T1078 Valid Accounts) |
| 09:32 | `sudo` escalation to root (`/bin/bash`) | TA0004 Privilege Escalation (T1548) |
| 09:32 | New user **`support` created with UID=0** (root-level) | TA0003 Persistence (T1136 Create Account) |
| 09:33 | Root crontab replaced; `/tmp/.update.sh` pulls remote payload | TA0003 Persistence (T1053 Scheduled Task) |
| 09:36 | **1 MB outbound transfer** to 45.148.10.77 over port 443 | TA0010 Exfiltration (T1041) |
| 09:37 | Attacker session closed | — |

---

## 3. Detection Details

### 3.1 Reconnaissance — Port Scan
The firewall (UFW) blocked connection attempts from `45.148.10.77` to **9
distinct ports** (21, 22, 23, 25, 80, 443, 3306, 3389, 8080) within a few
seconds. A single source touching many ports in a short window is a classic
port-scan signature.

### 3.2 Brute-Force Attack
The same IP generated **48 failed password attempts** across **8 different
usernames** in roughly 6 minutes. Legitimate users do not fail login dozens of
times against accounts like `oracle`, `postgres`, and `root` — this is an
automated dictionary/brute-force attack.

### 3.3 Confirmed Breach
Critically, the brute-force IP then produced an **`Accepted password` event for
`admin`**. A successful login from an IP already flagged for brute-forcing is
the single strongest indicator that credentials were guessed and the account is
compromised.

### 3.4 Privilege Escalation & Persistence
- `admin` immediately ran `sudo` to obtain a root `/bin/bash` shell.
- A new user **`support` was created with `UID=0`** — a hidden account with
  full root privileges, designed to survive a password reset of `admin`.
- The root crontab was replaced and a script `/tmp/.update.sh` was set to pull
  a remote payload — a second persistence mechanism.

### 3.5 Data Exfiltration
A **1,048,576-byte (1 MB)** outbound transfer went from the server to the
attacker IP over port 443. Outbound bulk transfer to a known-malicious IP
indicates data was stolen.

---

## 4. Indicators of Compromise (IOCs)

| Type | Indicator |
|------|-----------|
| IP address | `45.148.10.77` |
| Malicious account | `support` (UID 0) |
| Compromised account | `admin` |
| File | `/tmp/.update.sh` |
| Remote payload | `http://45.148.10.77/x.sh` |
| Exfil channel | TCP/443 to 45.148.10.77 |

---

## 5. Recommendations / Response Actions

**Immediate (containment):**
1. Isolate `web-prod-01` from the network.
2. Block `45.148.10.77` at the perimeter firewall.
3. Delete the backdoor `support` account and inspect `/etc/passwd` for others.
4. Remove the malicious cron job and `/tmp/.update.sh`.

**Short term (eradication & recovery):**
5. Force-reset the `admin` password and all credentials on the host.
6. Rebuild the server from a known-good image (assume full compromise).
7. Review what data left in the 1 MB transfer for breach-notification needs.

**Long term (hardening):**
8. Disable SSH password auth; enforce key-based authentication.
9. Deploy **fail2ban** to auto-block brute-force sources.
10. Restrict SSH to a VPN / allow-listed IPs; enable MFA.
11. Forward logs to a SIEM with alerting on the patterns detected here.

---

## 6. Analyst Notes

This investigation followed a standard SOC workflow: **collect → parse →
detect → correlate → conclude**. The key analytical step was **correlation** —
no single log line is proof of a breach, but a brute-force source that then
logs in successfully, escalates, creates a UID-0 account, and exfiltrates data
forms an unambiguous attack chain.
