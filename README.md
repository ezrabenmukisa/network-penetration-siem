# Network Penetration Testing, SIEM Profiling & Incident Response Lab

A hands-on security lab built across **Kali Linux** (`192.168.139.226`), **Ubuntu Server** (`192.168.139.38`), and **macOS Wireshark**.

---

## The Problem & Goal

In small and mid-sized networks, security tools and practices are often tested in isolation-firewalls are configured without verifying how they hold up under real scans, logs sit scattered across separate files with no baseline to spot unusual traffic spikes, and recovery plans are rarely tested after an incident.

This lab solves that gap by connecting **offensive testing**, **automated detection**, **forensic evidence preservation**, and **service recovery** into one repeatable workflow:

1. **Server Setup & Hardening ([`scripts/setup_defense_node.sh`](scripts/setup_defense_node.sh)):** Configures Ubuntu with NTP time sync, centralized `rsyslog`, an Nginx round-robin load balancer distributing traffic between two local backend servers (`127.0.0.1:8081` and `8082`), and UFW firewall rules allowing only SSH (`22`) and HTTP (`80`).
2. **Baseline Traffic Profiling ([`scripts/capture_baseline.sh`](scripts/capture_baseline.sh)):** Uses `tcpdump` to record 15 seconds of normal HTTP traffic from Kali into [`pcaps/baseline_traffic.pcap`](pcaps/baseline_traffic.pcap) so normal packet rates are measured before any testing starts.
3. **Grey-Box Penetration Test ([`scripts/kali_greybox_pentest.sh`](scripts/kali_greybox_pentest.sh)):** Runs a 4-stage test from Kali against Ubuntu—scanning ports with `nmap -sS -sV`, sending a burst of 80 concurrent HTTP requests, and testing 6 failed SSH logins. Full findings are documented in the [Grey-Box Penetration Test Report](forensics/GreyBox_Pentest_Report.md).
4. **SIEM & Anomaly Detection ([`scripts/siem_anomaly_profiler.py`](scripts/siem_anomaly_profiler.py)):** Compares live logs (`auth.log`, Nginx access logs) and [`pcaps/attack_traffic.pcap`](pcaps/attack_traffic.pcap) against the baseline, flagging port scans, traffic spikes, and SSH brute-force attempts with CVE and CVSS severity context in [`forensics/siem_alerts.json`](forensics/siem_alerts.json).
5. **Forensics & Disaster Recovery ([`scripts/backup_and_recover.sh`](scripts/backup_and_recover.sh)):** Preserves logs and packet captures with SHA-256 hashes in [`forensics/evidence_chain_of_custody.sha256`](forensics/evidence_chain_of_custody.sha256), simulates web service defacement, and restores both backend nodes from an AES-256 encrypted backup.

---

## Policies & Reports

* **Governance Policies:** [BYOD & Incident Response Policy](policies/BYOD_and_Incident_Response_Policy.md) | [Business Continuity & Disaster Recovery Plan](policies/Disaster_Recovery_Plan.md)
* **Security Reports:** [Grey-Box Penetration Test Report](forensics/GreyBox_Pentest_Report.md) | [Incident Response & Forensics Report](forensics/Incident_Response_Report.md) (includes Cyber Kill Chain & Diamond Model analysis)
* **System Configurations:** [Nginx Load Balancer Config](configs/nginx_load_balancer.conf) | [UFW Firewall Rules](configs/ufw_firewall_acl.txt) | [Rsyslog Config](configs/rsyslog_siem.conf)

---

## Lab Screenshots

### 1. Normal Baseline Traffic (Wireshark)
Clean HTTP traffic (`pcaps/baseline_traffic.pcap`) captured over `eth0` prior to running the penetration test.
![Wireshark Baseline](screenshots/01_wireshark_baseline.png)

### 2. SIEM Alert Correlation & CVSS Scoring
The Python profiler detecting the port scan (`CVSS 5.3`), HTTP traffic spike (`CVSS 7.5`), and SSH brute-force attempts (`CVSS 8.1`) from `192.168.139.226`.
![SIEM Alerts](screenshots/02_siem_attack_alerts.png)

### 3. Nmap SYN Port Scan Capture (Wireshark)
Filtered view of `pcaps/attack_traffic.pcap` (`tcp.flags.syn == 1 && tcp.flags.ack == 0`) showing rapid port probing from Kali and `[SYN, ACK]` + `[RST]` responses on open ports `22` and `80`.
![Wireshark Attack Scan](screenshots/03_wireshark_attack_scan.png)

### 4. Forensics Chain of Custody & AES-256 Recovery
Preserving incident artifacts with SHA-256 checksums, simulating web node defacement, and restoring normal load-balanced service from an encrypted backup.
![Forensics and DR](screenshots/04_forensics_and_disaster_recovery.png)

---

## Running the Lab

```bash
# 1. On Ubuntu (192.168.139.38): Configure load balancer, firewall ACLs, and logging
./scripts/setup_defense_node.sh

# 2. Capture 15s baseline (run curl loop from Kali during capture)
./scripts/capture_baseline.sh

# 3. Start attack capture on Ubuntu, then run pentest script on Kali (192.168.139.226)
sudo timeout 45 tcpdump -i eth0 -w pcaps/attack_traffic.pcap host 192.168.139.226 &
./scripts/kali_greybox_pentest.sh

# 4. Run SIEM correlation, preserve forensic evidence, and test disaster recovery
python3 scripts/siem_anomaly_profiler.py
./scripts/backup_and_recover.sh
