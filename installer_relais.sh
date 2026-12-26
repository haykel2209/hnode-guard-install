#!/bin/bash
# HNODE GUARD — installation du RELAIS sur le serveur principal (une seule fois).
# Il écoute sur le port 8443, à part de tout le reste (H-DRIVER n'est pas touché).
set -e
[ "$(id -u)" = 0 ] || { echo "Lance avec sudo."; exit 1; }
export DEBIAN_FRONTEND=noninteractive
SRC="${HG_SOURCE:-https://raw.githubusercontent.com/haykel2209/hnode-guard-install/main}"
echo "== 1/5 Paquets…"
apt-get update -qq
apt-get install -y -qq apache2 php libapache2-mod-php openssl curl python3 qrencode >/dev/null
a2enmod ssl >/dev/null
echo "== 2/5 Fichiers du relais…"
mkdir -p /var/www/hnode-relais /opt/hnode-relais /etc/hnode-relais
for f in api.php gardien.py gardien_installer.sh; do curl -fsS --max-time 60 "$SRC/$f" -o /var/www/hnode-relais/$f; done
chown -R root:www-data /var/www/hnode-relais && chmod 640 /var/www/hnode-relais/*
chown www-data:www-data /opt/hnode-relais && chmod 700 /opt/hnode-relais
echo "== 3/5 Certificat (épinglé par l'appli et les gardiens)…"
if [ ! -f /etc/hnode-relais/cert.pem ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -subj "/CN=hnode-guard-relais" -keyout /etc/hnode-relais/cle.pem -out /etc/hnode-relais/cert.pem 2>/dev/null
  chmod 600 /etc/hnode-relais/cle.pem
fi
PIN=$(openssl x509 -in /etc/hnode-relais/cert.pem -outform DER | sha256sum | cut -d' ' -f1)
PINCURL=$(openssl x509 -in /etc/hnode-relais/cert.pem -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64)
echo "== 4/5 Site à part sur le port 8443…"
cat > /etc/apache2/sites-available/hnode-relais.conf <<'VH'
Listen 8443
<VirtualHost *:8443>
  DocumentRoot /var/www/hnode-relais
  DirectoryIndex api.php
  SSLEngine on
  SSLCertificateFile /etc/hnode-relais/cert.pem
  SSLCertificateKeyFile /etc/hnode-relais/cle.pem
  SSLProtocol -all +TLSv1.2 +TLSv1.3
  <Directory /var/www/hnode-relais>
    Require all granted
    AllowOverride None
    <FilesMatch "\.(py|sh)$">
      Require all denied
    </FilesMatch>
  </Directory>
</VirtualHost>
VH
a2ensite hnode-relais >/dev/null
command -v ufw >/dev/null && ufw allow 8443/tcp >/dev/null || true
apachectl configtest >/dev/null 2>&1 && systemctl reload apache2
echo "== 5/5 Code d'appairage…"
IP=$(curl -fsS --max-time 10 https://api.ipify.org || hostname -I | awk '{print $1}')
CODE="${PIN:0:8}-$(openssl rand -hex 4)"
php -r '$c=["adresse"=>$argv[1],"code"=>$argv[2],"pin_sha256"=>$argv[3],"pin_curl"=>$argv[4]];file_put_contents("/opt/hnode-relais/config.json",json_encode($c));' "$IP" "$CODE" "$PIN" "$PINCURL"
chown www-data:www-data /opt/hnode-relais/config.json && chmod 600 /opt/hnode-relais/config.json
echo
echo "=============================================="
echo " HNODE GUARD : relais installé."
echo " Dans l'appli, tape :"
echo "   Adresse : $IP"
echo "   Code    : $CODE"
echo " Le code ne marche qu'une fois."
echo
echo " Ou scanne ce QR dans l'appli (Accueil → Scanner le QR) :"
qrencode -t ANSIUTF8 "hnodeguard://relier?a=$IP&c=$CODE"
echo "=============================================="
