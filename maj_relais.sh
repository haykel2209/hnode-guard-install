#!/bin/bash
# HNODE GUARD — mettre à jour le relais (garde les clés, le téléphone relié et les serveurs).
set -e
[ "$(id -u)" = 0 ] || { echo "Lance avec sudo."; exit 1; }
SRC="https://raw.githubusercontent.com/haykel2209/hnode-guard-install/main"
command -v qrencode >/dev/null || { apt-get update -qq && apt-get install -y -qq qrencode >/dev/null; }
for f in api.php gardien.py gardien_installer.sh; do curl -fsS --max-time 60 "$SRC/$f" -o /var/www/hnode-relais/$f.new && mv /var/www/hnode-relais/$f.new /var/www/hnode-relais/$f; done
chown root:www-data /var/www/hnode-relais/* && chmod 640 /var/www/hnode-relais/*
[ -d /opt/hnode-gardien ] && cp /var/www/hnode-relais/gardien.py /opt/hnode-gardien/gardien.py && echo "== Gardien de ce serveur mis à jour aussi."
command -v geoiplookup >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq geoip-bin geoip-database >/dev/null 2>&1 || true
echo "== HNODE GUARD : relais mis à jour."
