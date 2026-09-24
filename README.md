# SOC Log Analysis — SSH Intrusion Investigation

A hands-on Security Operations Center (SOC) project that parses Linux
authentication logs, automatically detects a multi-stage attack, and produces a
professional incident report. Built to demonstrate the core day-to-day workflow
of a **Tier 1 SOC / Security Analyst**: log parsing, threat detection, event
correlation, and incident reporting.

---

## What this project shows

- Reading and parsing raw Linux `auth.log` data
- Writing detection logic for real attacker behaviour
  (brute force, port scans, privilege escalation, persistence, exfiltration)
- **Correlating** separate events into a single attack chain
- Mapping findings to the **MITRE ATT&CK** framework
- Writing a clear, actionable **incident report**

---

## The scenario

The log file (`logs/auth.log`) is from a production web server. Hidden inside
166 events of normal traffic is a complete intrusion by a single attacker
(`45.148.10.77`) that goes from reconnaissance all the way to data theft.

The analysis script finds it automatically.

---

## Repository structure

```
log-analysis/
├── README.md              # This file
├── INCIDENT_REPORT.md     # Full analyst incident report (the deliverable)
├── analyze_logs.py        # Detection & analysis script
├── generate_logs.py       # Script that generated the sample dataset
└── auth.log               # Sample authentication log (the evidence)
```

---

## How to run it

Requires only Python 3 (no external libraries).

```bash
python3 analyze_logs.py
```

The script prints a structured report: brute-force detection, port-scan
detection, the confirmed breach, persistence indicators, privilege escalation,
exfiltration, and a final verdict.

---

## Detection logic (summary)

| Detection | Method |
|-----------|--------|
| Brute force | Count failed logins per source IP; alert above a threshold |
| Port scan | Count distinct ports probed per source IP |
| Breach | A source flagged for brute force that then logs in **successfully** |
| Persistence | New accounts, especially `UID=0`; cron modifications |
| Privilege escalation | `sudo` to root |
| Exfiltration | Large outbound transfers to a suspicious IP |

The most important idea: **a single log line rarely proves an attack —
correlation across events does.**

---

## Key finding

A confirmed CRITICAL intrusion:

> **Recon (port scan) → Brute force → Successful login as `admin` → Privilege
> escalation → Root backdoor account `support` (UID 0) → Cron persistence →
> 1 MB data exfiltration.**

Full details and response recommendations are in
[`INCIDENT_REPORT.md`](./INCIDENT_REPORT.md).

---

## Skills demonstrated

`Log Analysis` · `Threat Detection` · `Incident Response` · `Python` ·
`MITRE ATT&CK` · `SOC Operations`

---

*Author: Zeshan Ali*
