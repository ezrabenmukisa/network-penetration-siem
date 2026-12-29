#!/usr/bin/env python3
import json
import re
import subprocess
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

PROJECT_DIR = Path("/Users/mukisabenezra/Cyber/network-penetration-siem")
BASELINE_PCAP = PROJECT_DIR / "pcaps" / "baseline_traffic.pcap"
NGINX_LOG = Path("/var/log/nginx/siem_access.log")
UFW_LOG = Path("/var/log/ufw.log")
AUTH_LOG = Path("/var/log/auth.log")
ALERT_REPORT = PROJECT_DIR / "forensics" / "siem_alerts.json"

# Threat Intelligence & CVE/CVSS Reference Mapping
THREAT_INTEL_DB = {
    "PORT_SCAN_RECON": {
        "kill_chain_phase": "1. Reconnaissance",
        "mitre_technique": "T1046 - Network Service Discovery",
        "related_cve": "CWE-200 (Exposure of Sensitive Information)",
        "cvss_score": 5.3,
        "severity": "MEDIUM",
        "intel_note": "Active SYN/port probing detected by perimeter UFW ACLs.",
    },
    "HTTP_TRAFFIC_SPIKE": {
        "kill_chain_phase": "2. Delivery / Exploitation",
        "mitre_technique": "T1498 / T1190 - Web Flood & Directory Enumeration",
        "related_cve": "CVE-2023-44487 (HTTP/2 Rapid Reset / DoS Pattern)",
        "cvss_score": 7.5,
        "severity": "HIGH",
        "intel_note": "Request rate exceeded 3x normal network baseline profile.",
    },
    "SSH_BRUTE_FORCE": {
        "kill_chain_phase": "3. Exploitation",
        "mitre_technique": "T1110.001 - Brute Force: Password Guessing",
        "related_cve": "CVE-2024-6387 (OpenSSH Signal Handler / Auth Abuse Context)",
        "cvss_score": 8.1,
        "severity": "HIGH",
        "intel_note": "Repeated authentication failures targeting SSH management plane.",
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

def analyze_nginx_traffic(baseline_pps: float) -> list[dict]:
    """Detects HTTP traffic spikes above baseline per source IP."""
    alerts = []
    if not NGINX_LOG.exists():
        return alerts

    ip_counts = Counter()
    ip_pattern = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+-")
    for line in NGINX_LOG.read_text(errors="ignore").splitlines():
        m = ip_pattern.match(line)
        if m:
            ip_counts[m.group(1)] += 1

    # Threshold: more than 25 requests (significantly above ~10-request baseline)
    threshold = max(25, int(baseline_pps * 15))
    for src_ip, count in ip_counts.items():
        if count > threshold:
            intel = THREAT_INTEL_DB["HTTP_TRAFFIC_SPIKE"]
            alerts.append({
                "alert_type": "HTTP_TRAFFIC_SPIKE",
                "source_ip": src_ip,
                "observed_requests": count,
                "baseline_threshold": threshold,
                **intel,
            })
    return alerts

def analyze_ufw_blocks() -> list[dict]:
    """Detects port scanning / unauthorized access attempts from UFW logs."""
    alerts = []
    if not UFW_LOG.exists():
        return alerts

    blocked_ports = defaultdict(set)
    blocked_counts = Counter()
    src_re = re.compile(r"SRC=(\d+\.\d+\.\d+\.\d+)")
    dpt_re = re.compile(r"DPT=(\d+)")

    for line in UFW_LOG.read_text(errors="ignore").splitlines():
        if "[UFW BLOCK]" in line:
            s_match = src_re.search(line)
            d_match = dpt_re.search(line)
            if s_match:
                ip = s_match.group(1)
                blocked_counts[ip] += 1
                if d_match:
                    blocked_ports[ip].add(d_match.group(1))

    for src_ip, count in blocked_counts.items():
        if count >= 5:
            intel = THREAT_INTEL_DB["PORT_SCAN_RECON"]
            alerts.append({
                "alert_type": "PORT_SCAN_RECON",
                "source_ip": src_ip,
                "blocked_packets": count,
                "probed_ports_sample": sorted(list(blocked_ports[src_ip]))[:10],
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
    alerts.extend(analyze_ufw_blocks())
    alerts.extend(analyze_nginx_traffic(baseline["baseline_pps"]))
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
