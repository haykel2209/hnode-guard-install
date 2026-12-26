#!/bin/bash
# HNODE GUARD — ajouter CE serveur à ton réseau. Toujours la même ligne :
#   curl -fsSL https://raw.githubusercontent.com/haykel2209/hnode-guard-install/main/ajouter.sh | sudo bash
set -e
[ "$(id -u)" = 0 ] || { echo "Lance avec sudo."; exit 1; }
export DEBIAN_FRONTEND=noninteractive
for p in qrencode openssl curl python3; do command -v $p >/dev/null || NEED="$NEED $p"; done
[ -n "$NEED" ] && { apt-get update -qq && apt-get install -y -qq $NEED >/dev/null; }
read -rp "Adresse du relais (celle de ton serveur principal) : " R </dev/tty
R=$(echo "$R" | tr -d ' ')
CERT=$(echo | openssl s_client -connect "$R:8443" 2>/dev/null | openssl x509 -outform PEM 2>/dev/null) || true
[ -n "$CERT" ] || { echo "Relais injoignable sur $R:8443 (port fermé ?)."; exit 1; }
PIN=$(echo "$CERT" | openssl x509 -outform DER | sha256sum | cut -d' ' -f1)
PINCURL=$(echo "$CERT" | openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64)
J=$(curl -fsSk --pinnedpubkey "sha256//$PINCURL" -H 'Content-Type: application/json' -d "{\"nom\":\"$(hostname)\"}" "https://$R:8443/?a=demande")
D=$(echo "$J" | python3 -c 'import sys,json;print(json.load(sys.stdin)["d"])')
C=$(echo "$J" | python3 -c 'import sys,json;print(json.load(sys.stdin)["code"])')
echo
echo "Dans l'appli HNODE GUARD : Agir → Scanner le QR d'un serveur"
qrencode -t ANSIUTF8 "hnodeguard://serveur?a=$R&d=$D&c=$C&p=${PIN:0:16}"
echo "Code court (si la caméra ne marche pas) : $C-${PIN:0:6}   (serveur : $(hostname))"
echo "J'attends ton empreinte… (15 minutes)"
for i in $(seq 1 300); do
  S=$(curl -sk --pinnedpubkey "sha256//$PINCURL" -o /tmp/hg_att -w '%{http_code}' "https://$R:8443/?a=attente&d=$D&c=$C") || S=000
  if [ "$S" = 200 ]; then
    T=$(python3 -c 'import json;print(json.load(open("/tmp/hg_att"))["invite"])'); rm -f /tmp/hg_att
    echo "Accepté. Installation du gardien…"
    curl -fsSk --pinnedpubkey "sha256//$PINCURL" "https://$R:8443/?a=installer&t=$T" | bash
    exit 0
  fi
  [ "$S" = 404 ] && { echo "Demande expirée. Relance la ligne."; exit 1; }
  sleep 3
done
echo "Pas de réponse du téléphone. Relance la ligne."; exit 1
