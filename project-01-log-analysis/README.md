# Project 01: SOC Tier Roles & Endpoint Authentication Log Analysis

## Overview
This project covers foundational Security Operations Center (SOC) tier responsibilities alongside hands-on authentication log analysis across **Kali Linux** (`/var/log/auth.log`) 
and **Windows** (`Security` Event Logs).

---

## 1. L1, L2, and L3 SOC Roles

| SOC Tier | Role Title | Primary Responsibilities | Escalation & Workflow |
| :--- | :--- | :--- | :--- |

--| **Tier 1 (L1)** | Alert Triage Analyst | Monitors incoming SIEM alerts in real time, validates true vs. false positives, enriches indicators (IPs, usernames, timestamps),
and documents initial ticket findings. | Closes benign false positives; escalates confirmed or suspicious incidents to **L2**. |

--| **Tier 2 (L2)** | Incident Responder | Investigates escalated tickets in depth, scopes affected hosts/accounts, executes containment (host isolation, account lock/password reset)
, and conducts root-cause analysis. | Remediates active incidents; escalates novel threats or detection gaps to **L3**. |

--| **Tier 3 (L3)** | Threat Hunter & Detection Engineer | Proactively hunts for stealthy threats missed by automated rules, reverse-engineers artifacts, builds custom SIEM
correlation rules, and tunes detection pipelines. | Feeds new detection rules and threat intelligence back to **L1/L2** workflows. |

---

## 2. Finding and Reading Linux `/var/log/auth.log` Entries

### Lab Configuration
On modern Debian/Kali Linux builds that default to `systemd-journald`, `rsyslog` was installed and enabled so authentication telemetry writes directly to `/var/log/auth.log`:

    sudo apt update && sudo apt install rsyslog -y
    sudo systemctl enable --now rsyslog

### Reading Authentication Logs

    # View recent authentication log entries
    sudo tail -n 30 /var/log/auth.log

    # Filter specifically for failed authentication attempts
    sudo grep -i "failed\|failure" /var/log/auth.log

### Key Fields in `auth.log`
* **Timestamp & Hostname:** Exact local date/time and machine name where the event occurred.
* **Service & PID:** Process handling authentication (e.g., `sshd`, `su`, `sudo`, `pam_unix`).
* **Outcome & User:** Indicates `Failed password` or `Accepted password` alongside the targeted username.
* **Source:** Origin IP address and source port of the connection.

---

## 3. Reading Windows Security Events in Event Viewer

1. Open **Event Viewer** (`eventvwr.msc`).
2. Navigate to **Windows Logs → Security** in the left pane.
3. Click **Filter Current Log...** in the right-hand **Actions** pane.
4. Enter `4624, 4625, 4672, 4720` in the **Includes/Excludes Event IDs** box and click **OK**.

### Evidence Screenshot (Windows Event Viewer)
![Windows Event Viewer Filtered Security Logs](./screenshots/02-windows%20event%20viewer.png)

---

## 4. Identifying Key Windows Security Event IDs (`4624`, `4625`, `4672`, `4720`)

| Event ID | Official Event Name | What It Means | SOC Analyst Investigation Focus |
| :--- | :--- | :--- | :--- |

--| **4624** | An account was successfully logged on | Generated when a user or service successfully authenticates to Windows. | Verify **Logon Type** (`2` Interactive, `3` Network,
`10` RemoteInteractive/RDP), source IP, and whether it follows `4625` failures. |

--| **4625** | An account failed to log on | Generated whenever a logon attempt fails due to invalid credentials or account restrictions. | Repeated `4625` events in a short window 
indicate brute-force guessing or password spraying. |

--| **4672** | Special privileges assigned to new logon | Fires when an account logs on with administrative privileges (`SeDebugPrivilege`, `SeBackupPrivilege`, etc.). 
| Filter out routine built-in `NT AUTHORITY\SYSTEM` noise and verify human admin privilege assignments. |

--| **4720** | A user account was created | Generated whenever a new local or domain user account is created. | Detect attacker persistence (backdoor accounts).
*(Note: On Windows Home editions, `4720` does not log by default because Local Security Policy `Audit User Account Management` is not enabled out of the box).* |

---

## 5. Lab Simulation: 10 Failed Logins in Linux VM & Detection

1. Enabled `rsyslog` on the Kali Linux VM to record authentication telemetry in `/var/log/auth.log`.
2. Executed **10 consecutive failed login attempts** via local/SSH authentication prompts.
3. Queried `/var/log/auth.log` using `grep` and `tail` to confirm all 10 failed authentication events were captured chronologically (`MITRE ATT&CK T1110 – Brute Force`).

### Evidence Screenshot (Linux `/var/log/auth.log`)
![Linux 10 Failed Login Attempts in auth.log](./screenshots/01-linux%20auth%20log.png)

---

## 6. Log Basics Guide (Quick Reference)

* **Authentication vs. Authorization:** Authentication verifies identity (`4624`/`4625` on Windows; `Accepted`/`Failed password` in `auth.log`), while authorization
   tracks elevated privileges (`4672` on Windows; `sudo` usage in `auth.log`).
* **Baseline Noise vs. True Anomalies:** Single password typos or `4672` events from `NT AUTHORITY\SYSTEM` are normal; rapid `4625` bursts followed by `4624` and `4672` on
   a standard user account indicate potential compromise.
* **Triage Checklist (Who, What, When, Where):** Identify the target account, event outcome, timestamp pattern, and source IP/hostname before escalating.      
