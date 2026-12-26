#!/bin/bash
# HNODE GUARD — installation du gardien sur ce serveur (une seule fois).
set -e
[ "$(id -u)" = 0 ] || { echo "Lance la ligne avec sudo."; exit 1; }
command -v python3 >/dev/null || { apt-get update -qq && apt-get install -y -qq python3 >/dev/null; }
command -v openssl >/dev/null || { apt-get update -qq && apt-get install -y -qq openssl >/dev/null; }
command -v geoiplookup >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq geoip-bin geoip-database >/dev/null 2>&1 || true
mkdir -p /opt/hnode-gardien && chmod 700 /opt/hnode-gardien
cd /opt/hnode-gardien
cat > config.json <<CFG
{"relais": "@@RELAIS@@", "pin": "@@PIN@@", "invite": "@@INVITE@@", "nom": "$(hostname)"}
CFG
chmod 600 config.json
curl -fsSk --pinnedpubkey 'sha256//@@PINCURL@@' --max-time 30 "@@RELAIS@@?a=gardien_py" -o gardien.py
python3 gardien.py inscrire
cat > /etc/systemd/system/hnode-gardien.service <<'UNIT'
[Unit]
Description=HNODE GUARD gardien
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/hnode-gardien/gardien.py tourner
UNIT
cat > /etc/systemd/system/hnode-gardien.timer <<'UNIT'
[Unit]
Description=HNODE GUARD gardien chaque minute
[Timer]
OnBootSec=30
OnUnitActiveSec=60
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now hnode-gardien.timer >/dev/null
python3 gardien.py tourner || true
echo "== HNODE GUARD : gardien installé. Le serveur apparaît dans l'appli d'ici une minute."
