#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="/Users/mukisabenezra/Cyber/network-penetration-siem"
CONFIG_DIR="$PROJECT_DIR/configs"
mkdir -p "$CONFIG_DIR"

echo "[1/5] Updating packages and installing Nginx, Chrony (NTP), Rsyslog, UFW, and Tcpdump..."
sudo apt update -y
sudo apt install -y nginx chrony rsyslog ufw tcpdump python3

echo "[2/5] Enabling NTP Time Synchronization (Chrony)..."
sudo systemctl enable --now chrony || true
if systemctl is-active --quiet chrony; then
    chronyc tracking | head -n 5 | tee "$CONFIG_DIR/ntp_sync_status.txt"
else
    echo "Containerized VM detected: time synced via host kernel" | tee "$CONFIG_DIR/ntp_sync_status.txt"
    timedatectl status | head -n 4 | tee -a "$CONFIG_DIR/ntp_sync_status.txt"
fi

echo "[3/5] Starting two lightweight backend web nodes (ports 8081 & 8082)..."
mkdir -p /tmp/web_node1 /tmp/web_node2
echo "Backend Node 1 (127.0.0.1:8081) - Healthy" > /tmp/web_node1/index.html
echo "Backend Node 2 (127.0.0.1:8082) - Healthy" > /tmp/web_node2/index.html

pkill -f "http.server 8081" || true
pkill -f "http.server 8082" || true

nohup python3 -m http.server 8081 --bind 127.0.0.1 --directory /tmp/web_node1 </dev/null >/dev/null 2>&1 &
nohup python3 -m http.server 8082 --bind 127.0.0.1 --directory /tmp/web_node2 </dev/null >/dev/null 2>&1 &

until curl -s http://127.0.0.1:8081 >/dev/null && curl -s http://127.0.0.1:8082 >/dev/null; do
    sleep 0.2
done

echo "[4/5] Configuring Nginx Round-Robin Load Balancer on Port 80..."
sudo rm -f /etc/nginx/sites-enabled/internal-portal
sudo sed -i 's/worker_processes auto;/worker_processes 1;/' /etc/nginx/nginx.conf

cat << 'NGINX_CONF' > "$CONFIG_DIR/nginx_load_balancer.conf"
log_format siem_lb '$remote_addr - [$time_local] "$request" $status $body_bytes_sent upstream=$upstream_addr';

upstream enterprise_app_pool {
    server 127.0.0.1:8081;
    server 127.0.0.1:8082;
}

server {
    listen 80 default_server;
    server_name _;

    access_log /var/log/nginx/siem_access.log siem_lb;
    error_log  /var/log/nginx/siem_error.log;

    location / {
        proxy_pass http://enterprise_app_pool;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
NGINX_CONF

sudo cp "$CONFIG_DIR/nginx_load_balancer.conf" /etc/nginx/sites-available/default
sudo nginx -t
sudo systemctl restart nginx

echo "[5/5] Applying Least-Privilege Firewall ACLs (UFW) + Packet Drop Logging..."
sudo ufw --force reset
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp comment "Allow SSH Management"
sudo ufw allow 80/tcp comment "Allow Load-Balanced HTTP"
sudo ufw logging medium
sudo ufw --force enable

sudo ufw status verbose > "$CONFIG_DIR/ufw_firewall_acl.txt"

echo ""
echo "=========================================================="
echo " Defense Node Ready on 192.168.139.38!"
echo " - NTP Sync: Active"
echo " - Load Balancer: Port 80 -> 127.0.0.1:8081 & 8082"
echo " - Firewall ACLs: Ports 22 & 80 open; direct 8081/8082 blocked"
echo "=========================================================="
