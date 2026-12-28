#!/bin/bash
# H-DRIVER : téléphonie Asterisk chiffrée (TLS + SRTP), vidéo pour les amis, numéros par pays, QR Linphone.
# Usage : curl -fsSL .../voip/asterisk.sh | bash          (nom par défaut : tel.h-driver.fr)
#         curl -fsSL .../voip/asterisk.sh | bash -s autre.nom.fr
set -e
DOM="${1:-tel.h-driver.fr}"
RAW=https://raw.githubusercontent.com/haykel2209/hnode-guard-install/main/voip
[ "$(id -u)" = 0 ] || { echo "Lance-le en root."; exit 1; }
. /etc/os-release
case "$ID" in ubuntu|debian) ;; *) echo "Système non prévu : $PRETTY_NAME"; exit 1;; esac
echo "== Système : $PRETTY_NAME · nom : $DOM"

# 1. Le nom doit pointer vers ce serveur
IPNOM=$(getent ahostsv4 "$DOM" | awk 'NR==1{print $1}')
if [ -z "$IPNOM" ] || ! hostname -I | tr ' ' '\n' | grep -qx "$IPNOM"; then
  echo "STOP : $DOM ne pointe pas vers ce serveur (il donne « ${IPNOM:-rien} », ce serveur est $(hostname -I | awk '{print $1}'))."
  echo "Vérifie le DNS dans Cloudflare (type A, nuage gris), attends 5 minutes et relance. Rien n'a été touché."
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
[ "$ID" = ubuntu ] && { apt-get install -y -q software-properties-common >/dev/null; add-apt-repository -y universe >/dev/null; apt-get update -q; }
apt-get install -y -q asterisk fail2ban qrencode certbot python3 >/dev/null
UFW=0; command -v ufw >/dev/null && ufw status | grep -q 'Status: active' && UFW=1

# 2. Certificat
if [ ! -f "/etc/letsencrypt/live/$DOM/fullchain.pem" ]; then
  [ $UFW = 1 ] && ufw allow 80/tcp >/dev/null
  if ! ss -lnt | grep -q ':80 '; then
    certbot certonly --standalone -d "$DOM" --register-unsafely-without-email --agree-tos -n
  elif systemctl is-active -q apache2; then
    apt-get install -y -q python3-certbot-apache >/dev/null; certbot certonly --apache -d "$DOM" --register-unsafely-without-email --agree-tos -n
  elif systemctl is-active -q nginx; then
    apt-get install -y -q python3-certbot-nginx >/dev/null; certbot certonly --nginx -d "$DOM" --register-unsafely-without-email --agree-tos -n
  else
    echo "STOP : le port 80 est pris par un programme inconnu, je ne peux pas faire le certificat :"; ss -lntp | grep ':80 '; exit 1
  fi
fi
mkdir -p /etc/asterisk/keys /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/hdriver-asterisk.sh <<H
#!/bin/sh
cp -L /etc/letsencrypt/live/$DOM/fullchain.pem /etc/asterisk/keys/tel.crt
cp -L /etc/letsencrypt/live/$DOM/privkey.pem /etc/asterisk/keys/tel.key
chown asterisk:asterisk /etc/asterisk/keys/tel.*; chmod 600 /etc/asterisk/keys/tel.key
asterisk -rx "module reload res_pjsip.so" >/dev/null 2>&1 || true
H
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/hdriver-asterisk.sh
/etc/letsencrypt/renewal-hooks/deploy/hdriver-asterisk.sh

# 3. Configuration Asterisk
cd /etc/asterisk
mkdir -p /root/asterisk-origine && cp -n pjsip.conf extensions.conf modules.conf rtp.conf /root/asterisk-origine/ 2>/dev/null || true
grep -q 'noload => chan_sip.so' modules.conf || echo 'noload => chan_sip.so' >> modules.conf
mkdir -p -m 700 /etc/hdriver-voip
echo "$DOM" > /etc/hdriver-voip/domaine
curl -fsSL "$RAW/hdriver-poste" -o /usr/local/sbin/hdriver-poste.new
python3 -m py_compile /usr/local/sbin/hdriver-poste.new && mv /usr/local/sbin/hdriver-poste.new /usr/local/sbin/hdriver-poste
chmod 700 /usr/local/sbin/hdriver-poste
curl -fsSL "$RAW/hdriver-reveil" -o /usr/local/sbin/hdriver-reveil.new
python3 -m py_compile /usr/local/sbin/hdriver-reveil.new && mv /usr/local/sbin/hdriver-reveil.new /usr/local/sbin/hdriver-reveil
chown root:asterisk /usr/local/sbin/hdriver-reveil; chmod 750 /usr/local/sbin/hdriver-reveil
install -d -o asterisk -g asterisk -m 700 /var/lib/asterisk/hdriver
rm -rf /usr/local/sbin/__pycache__
# reprise des 140 et 150 du premier essai
if [ ! -f /etc/hdriver-voip/postes.json ] && [ -f /root/hdriver-voip.txt ]; then
  python3 - <<'P'
import json, os
p = {}
noms = {'140': 'Haykel', '150': 'Haykel iPhone'}
for l in open('/root/hdriver-voip.txt'):
    a = l.split()
    if len(a) == 2: p[a[0]] = {'nom': noms.get(a[0], 'Poste ' + a[0]), 'mdp': a[1]}
json.dump(p, open('/etc/hdriver-voip/postes.json', 'w'), ensure_ascii=False, indent=1)
os.chmod('/etc/hdriver-voip/postes.json', 0o600)
P
  shred -u /root/hdriver-voip.txt 2>/dev/null || rm -f /root/hdriver-voip.txt
fi
[ -f /etc/hdriver-voip/postes.json ] || { echo '{}' > /etc/hdriver-voip/postes.json; chmod 600 /etc/hdriver-voip/postes.json; }
cat > pjsip.conf <<P
; H-DRIVER : écrit par asterisk.sh. Seul le chiffré (TLS) est accepté.
[global]
type=global
user_agent=H-DRIVER
endpoint_identifier_order=username,ip

[transport-tls]
type=transport
protocol=tls
bind=0.0.0.0:5061
cert_file=/etc/asterisk/keys/tel.crt
priv_key_file=/etc/asterisk/keys/tel.key
method=tlsv1_2
allow_reload=yes

#include pjsip_postes.conf
P
cat > extensions.conf <<'P'
; H-DRIVER : écrit par asterisk.sh
[general]
static=yes
writeprotect=yes

[default]
exten => _X.,1,Hangup()

[hdriver]
exten => _[1-9]XX,1,Dial(PJSIP/${EXTEN},30)
 same => n,Hangup()
exten => _[1-9]XX.,1,GotoIf($[${LEN(${EXTEN})} > 9]?fin)
 same => n,Dial(PJSIP/${EXTEN},30)
 same => n(fin),Hangup()
P
cat > rtp.conf <<'P'
[general]
rtpstart=16384
rtpend=32768
P
grep -q '^security.log' logger.conf || sed -i 's/^messages.log *=>.*/&\nsecurity.log => security/' logger.conf
chown root:asterisk pjsip.conf extensions.conf; chmod 640 pjsip.conf
python3 - <<'P'
import importlib.util, importlib.machinery
l = importlib.machinery.SourceFileLoader('hp', '/usr/local/sbin/hdriver-poste')
s = importlib.util.spec_from_loader('hp', l); m = importlib.util.module_from_spec(s); l.exec_module(m)
m.ecrire_conf(m.charger())
P
systemctl enable asterisk >/dev/null 2>&1 || true
systemctl restart asterisk

# 4. Pare-feu : on ferme le non chiffré
if [ $UFW = 1 ]; then
  ufw delete allow 5060/udp >/dev/null 2>&1 || true
  ufw delete allow 5060/tcp >/dev/null 2>&1 || true
  ufw allow 5061/tcp >/dev/null; ufw allow 16384:32768/udp >/dev/null
fi
cat > /etc/fail2ban/jail.d/asterisk.conf <<'P'
[asterisk]
enabled = true
port = 5061
protocol = tcp
logpath = /var/log/asterisk/security.log
          /var/log/asterisk/messages.log
maxretry = 5
bantime = 1h
P
touch /var/log/asterisk/security.log /var/log/asterisk/messages.log
chown asterisk:asterisk /var/log/asterisk/*.log
asterisk -rx "logger reload" >/dev/null 2>&1 || true
systemctl restart fail2ban || true
sleep 4
echo
PB=0
systemctl is-active -q asterisk && echo "== Asterisk tourne." || { echo "== PROBLÈME : Asterisk ne tourne pas."; journalctl -u asterisk -n 15 --no-pager; PB=1; }
asterisk -rx "pjsip show transports" 2>/dev/null | grep -q transport-tls && echo "== Chiffrement TLS : en marche (port 5061)." || { echo "== PROBLÈME : le chiffrement ne démarre pas."; PB=1; }
fail2ban-client status 2>/dev/null | grep -q asterisk && echo "== fail2ban protège le téléphone et SSH." || { echo "== PROBLÈME : fail2ban. Tape : fail2ban-client status"; PB=1; }
[ $PB = 1 ] && { echo "Envoie-moi une photo de cet écran."; exit 1; }
echo
echo "== C'est prêt. Numéros actuels :"; hdriver-poste liste
echo
echo "Pour créer un numéro et son QR :  hdriver-poste ajouter 216001 \"Nom Prénom\""
echo "Pour refaire le QR du 140 :        hdriver-poste qr 140"
