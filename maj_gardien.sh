#!/bin/bash
# HNODE GUARD — mettre à jour le gardien de CE serveur (une seule fois : ensuite, bouton « Mettre à jour le gardien » dans l'appli).
#   curl -fsSL https://raw.githubusercontent.com/haykel2209/hnode-guard-install/main/maj_gardien.sh | bash
set -e
[ "$(id -u)" = 0 ] || { echo "Lance en root (ou avec sudo)."; exit 1; }
[ -d /opt/hnode-gardien ] || { echo "Pas de gardien HNODE GUARD sur ce serveur."; exit 1; }
curl -fsSL https://raw.githubusercontent.com/haykel2209/hnode-guard-install/main/gardien.py -o /opt/hnode-gardien/gardien.py.neuf
python3 -m py_compile /opt/hnode-gardien/gardien.py.neuf && mv /opt/hnode-gardien/gardien.py.neuf /opt/hnode-gardien/gardien.py
command -v geoiplookup >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq geoip-bin geoip-database >/dev/null 2>&1 || true
echo "== Gardien mis à jour (pays des attaques, qui est connecté, fail2ban, nouvelles commandes)."
