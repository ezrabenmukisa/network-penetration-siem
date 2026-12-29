# Business Continuity & Disaster Recovery Plan (DRP)

**Document ID:** BCP-DRP-001  
**Target Service:** Load-Balanced Enterprise Web Application (`192.168.139.38`)

---

## 1. Recovery Objectives
* **Recovery Time Objective (RTO):** **$\le 15$ minutes** from incident containment to full restoration of load-balanced HTTP service.
* **Recovery Point Objective (RPO):** **$\le 24$ hours** (zero data loss for static application configurations and web roots via automated pre-change encrypted snapshots).

## 2. Backup Security & Integrity Standards
* **Encryption at Rest:** All backup archives must be encrypted using **AES-256-CBC** with **PBKDF2** key derivation (`web_service_backup.tar.gz.enc`). Unencrypted tarballs must be purged immediately after encryption.
* **Integrity Verification:** Every encrypted backup must maintain an accompanying **SHA-256 digest** (`.sha256`), which must pass `sha256sum -c` verification prior to restoration to prevent restoring corrupted or adversary-poisoned archives.

## 3. Step-by-Step Disaster Recovery Procedure
1. **Confirm Containment:** Verify the threat vector is blocked via UFW firewall ACLs and forensic evidence (`evidence_chain_of_custody.sha256`) is secured.
2. **Verify Backup Integrity:** Run `sha256sum -c backups/web_service_backup.tar.gz.enc.sha256`.
3. **Decrypt & Restore:** Execute `scripts/backup_and_recover.sh` to decrypt the AES-256 archive, extract clean web roots (`/tmp/web_node1`, `/tmp/web_node2`) and Nginx load-balancer configs, and reload `nginx`.
4. **Operational Validation:** Confirm HTTP `200 OK` responses across both upstream backend pool members (`127.0.0.1:8081` and `127.0.0.1:8082`) before reopening external traffic.
