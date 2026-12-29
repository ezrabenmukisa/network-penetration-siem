#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="/Users/mukisabenezra/Cyber/network-penetration-siem"
FORENSICS_DIR="$PROJECT_DIR/forensics"
BACKUP_DIR="$PROJECT_DIR/backups"
BACKUP_PASS="EnterpriseDRBackup2026!"

mkdir -p "$FORENSICS_DIR/collected_logs" "$BACKUP_DIR"

echo "=================================================================="
echo "  DIGITAL FORENSICS COLLECTION & DISASTER RECOVERY WORKFLOW"
echo "=================================================================="

# --- PART 1: DIGITAL FORENSICS EVIDENCE COLLECTION & CHAIN OF CUSTODY ---
echo ""
echo "[1/4] Collecting Incident Logs & Artifacts (Forensics Phase 1)..."
cp /var/log/auth.log "$FORENSICS_DIR/collected_logs/auth.log"
cp /var/log/nginx/siem_access.log "$FORENSICS_DIR/collected_logs/siem_access.log"
cp "$PROJECT_DIR/configs/ufw_firewall_acl.txt" "$FORENSICS_DIR/collected_logs/ufw_firewall_acl.txt"

CUSTODY_FILE="$FORENSICS_DIR/evidence_chain_of_custody.sha256"
{
    echo "# Digital Forensics Chain of Custody - SHA-256 Checksums"
    echo "# Collected UTC: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    sha256sum "$PROJECT_DIR/pcaps/baseline_traffic.pcap" \
              "$PROJECT_DIR/pcaps/attack_traffic.pcap" \
              "$FORENSICS_DIR/siem_alerts.json" \
              "$FORENSICS_DIR/collected_logs/auth.log" \
              "$FORENSICS_DIR/collected_logs/siem_access.log" \
              "$FORENSICS_DIR/collected_logs/ufw_firewall_acl.txt"
} > "$CUSTODY_FILE"

echo "      Chain-of-Custody SHA-256 manifest saved -> $CUSTODY_FILE"

# --- PART 2: ENCRYPTED DISASTER RECOVERY BACKUP (AES-256) ---
echo ""
echo "[2/4] Creating AES-256 Encrypted Service & Config Backup..."
TAR_ARCHIVE="$BACKUP_DIR/web_service_backup.tar.gz"
ENC_ARCHIVE="$BACKUP_DIR/web_service_backup.tar.gz.enc"

tar -czf "$TAR_ARCHIVE" -C / tmp/web_node1 tmp/web_node2 "$PROJECT_DIR/configs/nginx_load_balancer.conf"
openssl enc -aes-256-cbc -salt -pbkdf2 -pass pass:"$BACKUP_PASS" -in "$TAR_ARCHIVE" -out "$ENC_ARCHIVE"
rm -f "$TAR_ARCHIVE"
sha256sum "$ENC_ARCHIVE" > "$ENC_ARCHIVE.sha256"
echo "      Encrypted Backup Ready -> $ENC_ARCHIVE"

# --- PART 3: SIMULATE SERVICE DEFACEMENT / DATA LOSS ---
echo ""
echo "[3/4] Simulating Post-Exploitation Defacement / Data Loss on Web Nodes..."
echo "HACKED BY ADVERSARY - SERVICE DEFACED" > /tmp/web_node1/index.html
rm -f /tmp/web_node2/index.html
echo "      Node 1 Defaced: $(cat /tmp/web_node1/index.html)"
echo "      Node 2 Status:  index.html deleted!"

# --- PART 4: AUTOMATED DISASTER RECOVERY RESTORATION ---
echo ""
echo "[4/4] Executing Disaster Recovery Plan (Verify Hash -> Decrypt -> Restore)..."
sha256sum -c "$ENC_ARCHIVE.sha256"

RESTORE_TAR="$BACKUP_DIR/restored_service.tar.gz"
openssl enc -d -aes-256-cbc -pbkdf2 -pass pass:"$BACKUP_PASS" -in "$ENC_ARCHIVE" -out "$RESTORE_TAR"
tar -xzf "$RESTORE_TAR" -C /
rm -f "$RESTORE_TAR"

sudo systemctl reload nginx
echo "      Restored Node 1: $(curl -s http://127.0.0.1:8081)"
echo "      Restored Node 2: $(curl -s http://127.0.0.1:8082)"
echo ""
echo "=================================================================="
echo "  DISASTER RECOVERY COMPLETE - NORMAL OPERATIONS RESUMED!"
echo "=================================================================="
