# Security Incident Response & Digital Forensics Report

**Incident ID:** INC-2026-1229-01  
**Date (UTC / EAT):** December 29, 2026 (`Africa/Kampala`, UTC+3)  
**Affected Asset:** `192.168.139.38` (Ubuntu Enterprise Load-Balanced Web Server)  
**Status:** Contained, Eradicated, and Recovered

---

## 1. Executive Summary & Technical Attack Attribution
On December 29, 2026, automated SIEM correlation (`scripts/siem_anomaly_profiler.py`) detected three high-priority anomalies originating from internal subnet host **`192.168.139.226`** (MAC Address: **`72:f3:f4:b0:99:36`**):
1. A multi-port TCP SYN stealth scan (`PORT_SCAN_RECON`, CVSS 5.3).
2. An 88-request HTTP volumetric spike (`HTTP_TRAFFIC_SPIKE`, CVSS 7.5).
3. Repeated failed SSH login attempts targeting `pentest_user` (`SSH_BRUTE_FORCE`, CVSS 8.1).

---

## 2. Digital Forensics Process (4-Stage Workflow)
1. **Collection:** Preserved volatile network captures (`pcaps/attack_traffic.pcap`), SIEM alert output (`forensics/siem_alerts.json`), and host logs (`auth.log`, `siem_access.log`, `ufw_firewall_acl.txt`) with NTP-synchronized timestamps. Computed SHA-256 digests in [`evidence_chain_of_custody.sha256`](evidence_chain_of_custody.sha256) to guarantee evidence integrity.
2. **Examination:** Filtered `attack_traffic.pcap` in Wireshark (`tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.src == 192.168.139.226`) and inspected Nginx/SSH logs.
3. **Analysis:** Confirmed sequential sub-millisecond SYN probing across ports `20–100` and `8080–8085`, followed immediately by RST packets on open ports (`22`, `80`), proving automated `nmap -sS` reconnaissance prior to HTTP flood and SSH credential guessing.
4. **Reporting:** Documented timeline, attribution, threat models, and remediation controls in this report.

---

## 3. Cyber Kill Chain Mapping

| Kill Chain Stage | Adversary Activity Observed | Forensic Evidence Source |
| :--- | :--- | :--- |
| **1. Reconnaissance** | ARP resolution + TCP SYN sweep across 87 ports (`20–100`, `8080–8085`). | `pcaps/attack_traffic.pcap` (Packets 1–50) |
| **2. Weaponization** | Automated Nmap scripting + Bash concurrent HTTP & SSH loops prepared on Kali. | `scripts/kali_greybox_pentest.sh` |
| **3. Delivery** | 88 rapid HTTP `GET` requests sent to Nginx reverse proxy (`192.168.139.38:80`). | `forensics/collected_logs/siem_access.log` |
| **4. Exploitation** | 6 rapid SSH authentication attempts against `pentest_user`. | `forensics/collected_logs/auth.log` |
| **5. Installation / Impact** | Simulated web defacement on Node 1 & file deletion on Node 2. | `scripts/backup_and_recover.sh` |
| **6. Actions on Objectives** | Attempted service disruption & unauthorized management access (blocked by UFW & key-only auth). | `forensics/siem_alerts.json` |

---

## 4. Diamond Model of Intrusion Analysis
* **Adversary:** Grey-Box Red Team Operator / Unauthorized Internal Host (`192.168.139.226`).
* **Capability:** `nmap` TCP SYN/version scanner, concurrent HTTP flood scripting (`curl`), automated SSH password guessing.
* **Infrastructure:** Kali Linux VM (`192.168.139.226`, MAC `72:f3:f4:b0:99:36`) operating on local `192.168.139.0/24` bridge.
* **Victim:** Ubuntu Defense Node (`192.168.139.38`, MAC `8a:02:d6:01:84:61`) hosting Nginx load balancer and OpenSSH.

---

## 5. Incident Response Lifecycle Execution
1. **Preparation:** Deployed NTP time sync, `rsyslog`, UFW default-deny ACLs, baseline PCAP profiling, and AES-256 encrypted backups.
2. **Detection & Analysis:** Triggered 3 correlated SIEM alerts enriched with CVE/CVSS scores.
3. **Containment:** Verified UFW blocked all non-essential ports (`8081`, `8082`); isolated source IP `192.168.139.226`.
4. **Eradication:** Purged defaced web artifacts on `/tmp/web_node1` and `/tmp/web_node2`.
5. **Recovery:** Executed `scripts/backup_and_recover.sh`, verified SHA-256 backup integrity, restored clean web nodes from AES-256 archive, and confirmed HTTP 200 health across both load-balanced backends.
6. **Lessons Learned:** Implement Nginx rate limiting and Fail2ban automated IP banning.
