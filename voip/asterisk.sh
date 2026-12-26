#!/bin/bash
# H-DRIVER : téléphonie Asterisk sur Ubuntu (ou Debian). Numéros 140 et 150 pour le premier essai.
set -e
[ "$(id -u)" = 0 ] || { echo "Lance-le en root."; exit 1; }
. /etc/os-release
case "$ID" in ubuntu|debian) ;; *) echo "Système non prévu : $PRETTY_NAME"; exit 1;; esac
echo "== Système : $PRETTY_NAME"
if ss -lnu | grep -q ':5060 '; then
  if ! pgrep -x asterisk >/dev/null; then echo "Le port 5060 est déjà pris par un autre programme. J'arrête, rien n'est touché."; ss -lnup | grep ':5060 '; exit 1; fi
fi
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
[ "$ID" = ubuntu ] && { apt-get install -y -q software-properties-common >/dev/null; add-apt-repository -y universe >/dev/null; apt-get update -q; }
apt-get install -y -q asterisk pwgen fail2ban
cd /etc/asterisk
mkdir -p /root/asterisk-origine && cp -n pjsip.conf extensions.conf modules.conf /root/asterisk-origine/ 2>/dev/null || true
grep -q 'noload => chan_sip.so' modules.conf || echo 'noload => chan_sip.so' >> modules.conf
F=/root/hdriver-voip.txt
if [ -f "$F" ] && grep -q '^140 ' "$F"; then P140=$(awk '/^140 /{print $2}' "$F"); P150=$(awk '/^150 /{print $2}' "$F")
else P140=$(pwgen -s 20 1); P150=$(pwgen -s 20 1); printf "140 %s\n150 %s\n" "$P140" "$P150" > "$F"; fi
chmod 600 "$F"
poste(){ cat <<P
[$1]
type=endpoint
context=hdriver
disallow=all
allow=opus,g722,alaw,ulaw
auth=$1-auth
aors=$1
direct_media=no
rtp_symmetric=yes
force_rport=yes
rewrite_contact=yes
[$1-auth]
type=auth
auth_type=userpass
username=$1
password=$2
[$1]
type=aor
max_contacts=2
remove_existing=yes
qualify_frequency=30

P
}
{ cat <<P
; H-DRIVER — fichier écrit par asterisk.sh
[transport-udp]
type=transport
protocol=udp
bind=0.0.0.0:5060

[transport-tcp]
type=transport
protocol=tcp
bind=0.0.0.0:5060

P
poste 140 "$P140"; poste 150 "$P150"; } > pjsip.conf
cat > extensions.conf <<'P'
; H-DRIVER — fichier écrit par asterisk.sh
[general]
static=yes
writeprotect=yes

[default]
exten => _X.,1,Hangup()

[hdriver]
exten => _[1-9]XX,1,Dial(PJSIP/${EXTEN},30)
 same => n,Hangup()
P
sed -i 's/^;\?rtpstart=.*/rtpstart=16384/; s/^;\?rtpend=.*/rtpend=32768/' rtp.conf
chown asterisk:asterisk pjsip.conf extensions.conf 2>/dev/null || true
chmod 640 pjsip.conf
systemctl enable asterisk >/dev/null 2>&1 || true
systemctl restart asterisk
if command -v ufw >/dev/null; then ufw allow 5060/udp >/dev/null; ufw allow 5060/tcp >/dev/null; ufw allow 16384:32768/udp >/dev/null; fi
cat > /etc/fail2ban/jail.d/asterisk.conf <<'P'
[asterisk]
enabled = true
port = 5060
protocol = all
logpath = /var/log/asterisk/messages
maxretry = 5
bantime = 1h
P
systemctl restart fail2ban || true
sleep 3
echo
if systemctl is-active -q asterisk; then echo "== Asterisk tourne."; else echo "== PROBLÈME : Asterisk ne tourne pas. Envoie une photo de ceci :"; journalctl -u asterisk -n 20 --no-pager; exit 1; fi
asterisk -rx "pjsip show endpoints" | grep -E 'Endpoint: +1[45]0' || true
IP=$(hostname -I | awk '{print $1}')
echo
echo "== C'est prêt. Pour Linphone : serveur $IP, numéros 140 et 150."
echo "== Les mots de passe sont dans /root/hdriver-voip.txt (commande : cat /root/hdriver-voip.txt). Ne les envoie à personne."
