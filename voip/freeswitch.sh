#!/bin/bash
# H-DRIVER — téléphonie interne (FreeSWITCH) sur Contabo, étape 1 : test 140 <-> 150.
#   curl -fsSL https://raw.githubusercontent.com/haykel2209/hnode-guard-install/main/voip/freeswitch.sh | bash
# Appels INTERNES seulement (aucune ligne extérieure : personne ne peut téléphoner à tes frais).
set -e
[ "$(id -u)" = 0 ] || { echo "Lance en root."; exit 1; }
. /etc/os-release
case "$ID-${VERSION_ID%%.*}" in debian-11|debian-12) ;; *) echo "Ce serveur est : $PRETTY_NAME. Ce script marche sur Debian 11 ou 12 : envoie cette ligne à Claude."; exit 1;; esac

if ! command -v freeswitch >/dev/null; then
  echo "FreeSWITCH a besoin d'un jeton SignalWire gratuit (voir le tuto)."
  read -rsp "Colle ton jeton ici (il ne s'affiche pas), puis Entrée : " TOKEN </dev/tty; echo
  [ -n "$TOKEN" ] || { echo "Pas de jeton : arrêt."; exit 1; }
  curl -sSL https://freeswitch.org/fsget | bash -s "$TOKEN" release install
fi
command -v freeswitch >/dev/null || { echo "FreeSWITCH ne s'est pas installé : envoie la photo à Claude."; exit 1; }

C=/etc/freeswitch
mdp() { tr -dc 'A-Za-z0-9' </dev/urandom | head -c 20; }
# mot de passe par défaut (1234) remplacé, comptes d'exemple retirés
sed -i "s/default_password=[^\"]*/default_password=$(mdp)/" $C/vars.xml
mkdir -p /root/freeswitch-origine && cp -rn $C/directory /root/freeswitch-origine/ 2>/dev/null || true
find $C/directory/default -maxdepth 1 -name '*.xml' -delete
# pas de profil extérieur (pas d'appels vers l'extérieur)
for f in external.xml external-ipv6.xml; do [ -f $C/sip_profiles/$f ] && mv $C/sip_profiles/$f $C/sip_profiles/$f.coupe; done
# numéros de test
: > /root/hdriver-voip.txt; chmod 600 /root/hdriver-voip.txt
for n in 140 150; do
  p=$(mdp)
  cat > $C/directory/default/$n.xml <<X
<include><user id="$n"><params><param name="password" value="$p"/></params>
<variables><variable name="user_context" value="default"/><variable name="effective_caller_id_name" value="H-DRIVER $n"/><variable name="effective_caller_id_number" value="$n"/></variables></user></include>
X
  echo "Numéro $n : mot de passe $p" >> /root/hdriver-voip.txt
done
# 100 à 999 : un numéro appelle un autre numéro, rien d'autre
cat > $C/dialplan/default/00_hdriver.xml <<'X'
<include><extension name="hdriver_interne"><condition field="destination_number" expression="^([1-9][0-9][0-9])$">
<action application="bridge" data="user/$1@${domain_name}"/></condition></extension></include>
X
chown -R freeswitch:freeswitch $C 2>/dev/null || true

# pare-feu : SSH gardé, téléphonie ouverte
if command -v ufw >/dev/null; then
  ufw allow OpenSSH >/dev/null; ufw allow 5060/udp >/dev/null; ufw allow 5060/tcp >/dev/null; ufw allow 16384:32768/udp >/dev/null
fi
# fail2ban : bannit ceux qui essaient des mots de passe sur la téléphonie
command -v fail2ban-client >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fail2ban >/dev/null
cat > /etc/fail2ban/jail.d/freeswitch.local <<'X'
[freeswitch]
enabled  = true
port     = 5060,5061
protocol = all
filter   = freeswitch
logpath  = /var/log/freeswitch/freeswitch.log
maxretry = 5
bantime  = 3600
X
systemctl enable --now freeswitch >/dev/null 2>&1 || true
systemctl restart freeswitch; sleep 5; systemctl restart fail2ban || true

IP=$(curl -fsS --max-time 10 https://api.ipify.org || hostname -I | awk '{print $1}')
echo
echo "== Téléphonie H-DRIVER prête (appels internes seulement)."
echo "   Serveur : $IP"
cat /root/hdriver-voip.txt
echo "   (gardé aussi dans /root/hdriver-voip.txt, lisible par root seul)"
systemctl is-active freeswitch
