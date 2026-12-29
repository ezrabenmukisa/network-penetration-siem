#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="/Users/mukisabenezra/Cyber/network-penetration-siem"
PCAP_FILE="$PROJECT_DIR/pcaps/baseline_traffic.pcap"
DURATION=15

echo "[1/2] Listening on eth0 for $DURATION seconds (Run traffic from Kali now)..."
sudo timeout "$DURATION" tcpdump -i eth0 -w "$PCAP_FILE" "port 80"
sudo chmod 644 "$PCAP_FILE"

echo "[2/2] Baseline Capture Complete!"
echo "      Saved PCAP: $PCAP_FILE ($(stat -c%s "$PCAP_FILE") bytes)"
echo "      Packet Summary:"
tcpdump -nn -r "$PCAP_FILE" | head -n 10
