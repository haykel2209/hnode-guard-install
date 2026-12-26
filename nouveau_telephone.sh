#!/bin/bash
# HNODE GUARD — relier à nouveau ton téléphone au relais (après une réinstallation de l'appli).
#   curl -fsSL https://raw.githubusercontent.com/haykel2209/hnode-guard-install/main/nouveau_telephone.sh | sudo bash
# Les serveurs, les sites et le journal sont gardés. L'ancien téléphone ne peut plus rien faire.
set -e
[ "$(id -u)" = 0 ] || { echo "Lance avec sudo."; exit 1; }
D=/opt/hnode-relais
[ -f $D/config.json ] || { echo "Pas de relais HNODE GUARD sur ce serveur."; exit 1; }
[ -f $D/telephone.json ] && mv $D/telephone.json "$D/telephone.ancien.$(date +%s).json"
CODE=$(php -r '$c=json_decode(file_get_contents($argv[1]),true);$c["code"]=substr($c["pin_sha256"],0,8)."-".bin2hex(random_bytes(4));file_put_contents($argv[1],json_encode($c));echo $c["adresse"]." ".$c["code"];' $D/config.json)
chown www-data:www-data $D/config.json && chmod 600 $D/config.json
IP=${CODE% *}; CODE=${CODE#* }
echo
echo "Dans l'appli HNODE GUARD : Accueil → Scanner le QR du relais"
command -v qrencode >/dev/null && qrencode -t ANSIUTF8 "hnodeguard://relier?a=$IP&c=$CODE"
echo " Adresse : $IP"
echo " Code    : $CODE   (ne marche qu'une fois)"
