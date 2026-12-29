# BYOD Network Access & Security Incident Response Policy

**Policy ID:** SEC-POL-OPS-002  
**Effective Date:** December 29, 2026  
**Compliance Alignment:** NIST SP 800-61 (Incident Handling), ISO/IEC 27001

---

## 1. Bring Your Own Device (BYOD) & Network Segmentation Rules
* **VLAN Isolation:** Personal and unmanaged BYOD endpoints must connect exclusively to an isolated Guest/BYOD VLAN and are strictly prohibited from direct Layer 2/Layer 3 access to production server subnets (`192.168.139.0/24`) or management interfaces (SSH Port 22).
* **Network Access Control (NAC) & ACLs:** All devices must authenticate via 802.1X / WPA3-Enterprise before receiving network access. Default-deny firewall Access Control Lists (ACLs) govern all inter-VLAN routing.
* **Endpoint Hygiene:** BYOD devices accessing corporate portals must enforce full-disk encryption, screen lock PIN/biometrics, and current OS security patches.

## 2. Logging, Time Synchronization & Monitoring Standards
* **NTP Synchronization:** All servers, firewalls, and network sensors must synchronize system clocks via NTP (`chrony` / `systemd-timesyncd`) to guarantee accurate forensic timeline correlation.
* **Centralized SIEM Collection:** Authentication logs (`auth.log`), firewall drop events (`ufw`), and web access logs (`nginx`) must forward continuously to centralized log storage for baseline anomaly detection.

## 3. Mandatory Incident Response & Evidence Preservation
* **Immediate Reporting:** Any suspected port scan, brute-force burst, malware alert, or unauthorized access must be reported to the Security Operations Center (SOC) within **15 minutes** of detection.
* **Chain of Custody:** First responders must preserve raw packet captures (`.pcap`) and system logs **before** rebooting systems or wiping infected directories, generating **SHA-256** checksums immediately upon collection.
* **Containment Authorization:** SOC analysts are authorized to immediately block offending source IPs at the perimeter firewall when automated SIEM correlation detects high-severity attacks ($\text{CVSS} \ge 7.0$).
