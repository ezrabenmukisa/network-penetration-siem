#!/usr/bin/env python3
import json
import re
import subprocess
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

PROJECT_DIR = Path("/Users/mukisabenezra/Cyber/network-penetration-siem")
BASELINE_PCAP = PROJECT_DIR / "pcaps" / "baseline_traffic.pcap"
ATTACK_PCAP = PROJECT_DIR / "pcaps" / "attack_traffic.pcap"
NGINX_LOG = Path("/var/log/nginx/siem_access.log")
AUTH_LOG = Path("/var/log/auth.log")
ALERT_REPORT = PROJECT_DIR / "forensics" / "siem_alerts.json"

THREAT_INTEL_DB = {
    "PORT_SCAN_RECON": {
        "kill_chain_phase": "1. Reconnaissance",
        "mitre_technique": "T1046 - Network Service Discovery",
        "related_cve": "CWE-200 (Exposure of Sensitive Information)",
        "cvss_score": 5.3,
        "severity": "MEDIUM",
        "intel_note": "Active TCP SYN port sweep across closed/filtered ports detected in PCAP.",
    },
    "HTTP_TRAFFIC_SPIKE": {
        "kill_chain_phase": "2. Delivery / Exploitation",
        "mitre_technique": "T1498 / T1190 - Web Flood & Service Enumeration",
        "related_cve": "CVE-2023-44487 (HTTP Rapid Request Spike / DoS Pattern)",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "intel_note": "HTTP request volume exceeded 3x normal network baseline profile.",
    },
    "SSH_BRUTE_FORCE": {
        "kill_chain_phase": "3. Exploitation",
        "mitre_technique": "T1110.001 - Brute Force: Password Guessing",
        "related_cve": "CVE-2024-6387 (OpenSSH Signal Handler / Auth Abuse Context)",
        "cvss_score": 8.1,
        "severity": "HIGH",
        "intel_note": "Repeated failed SSH authentication attempts targeting management plane.",
    },
}

def calculate_baseline_metrics() -> dict:
    """Profiles baseline_traffic.pcap to establish normal packets/sec."""
    if not BASELINE_PCAP.exists():
        return {"total_packets": 0, "duration_sec": 15.0, "baseline_pps": 2.0}

    result = subprocess.run(
        ["tcpdump", "-nn", "-r", str(BASELINE_PCAP)],
        capture_output=True,
        text=True,
        check=False,
    )
    lines = [ln for ln in result.stdout.splitlines() if ln.strip()]
    total_packets = len(lines)
    duration_sec = 15.0
    pps = round(total_packets / duration_sec, 2) if total_packets else 2.0
    return {
        "total_packets": total_packets,
        "duration_sec": duration_sec,
        "baseline_pps": pps,
    }

def analyze_pcap_port_scans() -> list[dict]:
    """Detects TCP SYN port scanning across multiple destination ports in attack_traffic.pcap."""
    alerts = []
    if not ATTACK_PCAP.exists():
        return alerts

    result = subprocess.run(
        ["tcpdump", "-nn", "-r", str(ATTACK_PCAP), "tcp[tcpflags] & tcp-syn != 0"],
        capture_output=True,
        text=True,
        check=False,
    )
    probed_ports = defaultdict(set)
    # Match: IP <src_ip>.<src_port> > 192.168.139.38.<dst_port>: Flags [S]
    pkt_re = re.compile(r"IP\s+(\d+\.\d+\.\d+\.\d+)\.\d+\s+>\s+192\.168\.139\.38\.(\d+):\s+Flags\s+\[S\]")

    for line in result.stdout.splitlines():
        m = pkt_re.search(line)
        if m:
            src_ip, dst_port = m.group(1), int(m.group(2))
            probed_ports[src_ip].add(dst_port)

    for src_ip, ports in probed_ports.items():
        if len(ports) >= 10:
            intel = THREAT_INTEL_DB["PORT_SCAN_RECON"]
            alerts.append({
                "alert_type": "PORT_SCAN_RECON",
                "source_ip": src_ip,
                "distinct_ports_probed": len(ports),
                "sample_ports": sorted(list(ports))[:10],
                **intel,
            })
    return alerts

def analyze_nginx_traffic() -> list[dict]:
    """Detects HTTP traffic spikes above 3x normal 10-request baseline."""
    alerts = []
    if not NGINX_LOG.exists():
        return alerts

    ip_counts = Counter()
    ip_pattern = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+-")
    for line in NGINX_LOG.read_text(errors="ignore").splitlines():
        m = ip_pattern.match(line)
        if m:
            ip_counts[m.group(1)] += 1

    baseline_requests = 10
    spike_threshold = baseline_requests * 3  # 30 requests
    for src_ip, count in ip_counts.items():
        if count > spike_threshold:
            intel = THREAT_INTEL_DB["HTTP_TRAFFIC_SPIKE"]
            alerts.append({
                "alert_type": "HTTP_TRAFFIC_SPIKE",
                "source_ip": src_ip,
                "observed_requests": count,
                "baseline_requests": baseline_requests,
                "spike_threshold": spike_threshold,
                **intel,
            })
    return alerts

def analyze_ssh_auth() -> list[dict]:
    """Detects SSH brute-force attempts in /var/log/auth.log."""
    alerts = []
    if not AUTH_LOG.exists():
        return alerts

    fail_counts = Counter()
    fail_re = re.compile(r"(?:Failed password|Invalid user).*from\s+(\d+\.\d+\.\d+\.\d+)")
    for line in AUTH_LOG.read_text(errors="ignore").splitlines():
        m = fail_re.search(line)
        if m:
            fail_counts[m.group(1)] += 1

    for src_ip, count in fail_counts.items():
        if count >= 4:
            intel = THREAT_INTEL_DB["SSH_BRUTE_FORCE"]
            alerts.append({
                "alert_type": "SSH_BRUTE_FORCE",
                "source_ip": src_ip,
                "failed_attempts": count,
                **intel,
            })
    return alerts

def run_siem():
    print("=" * 68)
    print("  SIEM LOG CORRELATOR & NETWORK ANOMALY PROFILER")
    print("=" * 68)

    baseline = calculate_baseline_metrics()
    print(f"\n[1] Network Baseline Profile ({BASELINE_PCAP.name}):")
    print(f"    Captured Baseline Packets: {baseline['total_packets']} over {baseline['duration_sec']}s")
    print(f"    Normal Baseline Rate:      {baseline['baseline_pps']} packets/sec")

    alerts = []
    alerts.extend(analyze_pcap_port_scans())
    alerts.extend(analyze_nginx_traffic())
    alerts.extend(analyze_ssh_auth())

    print(f"\n[2] Correlated Security Alerts Detected: {len(alerts)}\n")
    if not alerts:
        print("    [OK] All traffic and logs are within normal baseline thresholds.")
    else:
        for idx, alert in enumerate(alerts, 1):
            print(f"  ALERT #{idx}: [{alert['severity']} | CVSS {alert['cvss_score']}] {alert['alert_type']}")
            print(f"      Source IP:        {alert['source_ip']}")
            print(f"      Kill Chain Phase: {alert['kill_chain_phase']}")
            print(f"      CVE / Reference:  {alert['related_cve']}")
            print(f"      Intel Summary:    {alert['intel_note']}\n")

    report_payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "baseline_profile": baseline,
        "total_alerts": len(alerts),
        "alerts": alerts,
    }
    ALERT_REPORT.write_text(json.dumps(report_payload, indent=2))
    print(f"[3] Structured SIEM Alert JSON saved -> {ALERT_REPORT}\n")

if __name__ == "__main__":
    run_siem()
