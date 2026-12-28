#!/usr/bin/env python3
"""HNODE GUARD — gardien d'un serveur.
Chaque minute : envoie l'état du serveur au relais (HTTPS, certificat épinglé),
récupère les commandes, vérifie leur signature (clé du téléphone), exécute
seulement la liste fermée, renvoie le résultat. Aucune porte n'est ouverte ici."""
import hashlib, http.client, ipaddress, json, os, re, shutil, socket, ssl, subprocess, sys, tempfile, time, base64
from urllib.parse import urlparse

DIR = "/opt/hnode-gardien"
CONF = os.path.join(DIR, "config.json")
ETAT = os.path.join(DIR, "etat.json")
FENETRE = 300
POSTE = "/usr/local/sbin/hdriver-poste"
NUMERO = re.compile(r"^[1-9][0-9]{2,8}$")

SIMPLES = {"etat_complet", "maj_securite", "vider_tmp", "scan_ports", "debloquer_ip", "relancer_copie", "lancer_sauvegarde",
           "vider_cache_site", "maintenance_site", "renouveler_https", "scan_antivirus", "audit_anssi", "vpn_etat", "vpn_tester",
           "vpn_relancer", "tester_restauration", "journal_apache", "journal_ssh", "relancer_apache", "debannir_f2b", "journal_service", "tel_journal"}
DANGEREUSES = {"redemarrer_service", "redemarrer_serveur", "eteindre_serveur", "bloquer_ip", "confinement", "fin_confinement",
               "restaurer_site_hier", "bloquer_pays", "couper_sessions_admin", "changer_cles", "vpn_ajouter", "vpn_retirer",
               "vpn_changer_cles", "basculer_jumeau", "revenir_principal", "couper_session", "maj_gardien",
               "tel_ajouter", "tel_qr", "tel_manuel", "tel_supprimer", "vpn_installer", "tel_firebase", "tel_synchro", "ssh_couper", "ssh_ouvrir", "maj_relais"}
SERVICES_SUIVIS = re.compile(r"^(apache2|nginx|mariadb|mysql|php[0-9.]*-fpm|ssh|sshd|ufw|crowdsec|wg-quick@.*|hdriver-.*|tecas.*|kamel.*|hnode-.*)\.(service|timer)$")


def lire(p, d):
    try:
        with open(p) as f:
            return json.load(f)
    except Exception:
        return d


def ecrire(p, v):
    t = p + ".tmp"
    with open(t, "w") as f:
        json.dump(v, f)
    os.chmod(t, 0o600)
    os.replace(t, p)


def sh(cmd, timeout=120):
    try:
        r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, (r.stdout + r.stderr).strip()[-1800:]
    except Exception as e:
        return False, str(e)


def appel(conf, action, donnees):
    """POST JSON au relais. Le certificat doit être exactement celui épinglé."""
    u = urlparse(conf["relais"])
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # remplacé par l'épinglage ci-dessous
    c = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=30)
    c.connect()
    vu = hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()
    if vu != conf["pin"]:
        c.close()
        raise RuntimeError("certificat du relais inattendu : arrêt")
    c.request("POST", "/?a=" + action, body=json.dumps(donnees), headers={"Content-Type": "application/json"})
    r = c.getresponse()
    texte = r.read().decode()
    c.close()
    return json.loads(texte or "{}")


# ---------- état du serveur ----------
def services():
    ok, out = sh(["systemctl", "list-units", "--all", "--no-legend", "--plain", "--type=service,timer"])
    res = {}
    for l in out.splitlines():
        p = l.split()
        if p and SERVICES_SUIVIS.match(p[0]):
            res[p[0]] = p[2] if len(p) > 2 else "?"
    return res


def reseau():
    tot_in = tot_out = 0
    for l in open("/proc/net/dev").read().splitlines()[2:]:
        nom, v = l.split(":", 1)
        if nom.strip() == "lo":
            continue
        c = v.split()
        tot_in += int(c[0]); tot_out += int(c[8])
    return tot_in, tot_out


def rapport(etat):
    r = {}
    charge = open("/proc/loadavg").read().split()
    r["charge"] = float(charge[0]); r["coeurs"] = os.cpu_count() or 1
    mem = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo") if ":" in l}
    r["memoire"] = round(100 * (1 - mem.get("MemAvailable", 0) / max(mem.get("MemTotal", 1), 1)))
    du = shutil.disk_usage("/")
    r["disque"] = round(100 * du.used / du.total); r["disque_libre_go"] = round(du.free / 1e9, 1)
    r["depuis"] = int(float(open("/proc/uptime").read().split()[0]))
    # prévision du disque : une mesure par jour, pente sur 14 jours
    jour = time.strftime("%Y-%m-%d")
    hist = etat.setdefault("disque_hist", {})
    hist[jour] = du.used
    for k in sorted(hist)[:-14]:
        hist.pop(k)
    ks = sorted(hist)
    if len(ks) >= 3:
        pente = (hist[ks[-1]] - hist[ks[0]]) / (len(ks) - 1)
        r["disque_plein_jours"] = int(du.free / pente) if pente > 0 else None
    # trafic par seconde depuis la dernière mesure
    i, o = reseau(); t = time.time()
    p = etat.get("net")
    if p and t > p[2]:
        r["entrant_ko_s"] = round((i - p[0]) / 1024 / (t - p[2]), 1)
        r["sortant_ko_s"] = round((o - p[1]) / 1024 / (t - p[2]), 1)
    etat["net"] = [i, o, t]
    r["services"] = services()
    # pour chaque programme : depuis quand il tourne, combien de redémarrages, dernier résultat
    det = {}
    for u in list(r["services"])[:30]:
        ok, out = sh(["systemctl", "show", u, "-p", "ActiveEnterTimestamp", "-p", "NRestarts", "-p", "Result", "-p", "Description", "-p", "LastTriggerUSec"])
        d = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
        det[u] = {"depuis": d.get("ActiveEnterTimestamp", ""), "redemarrages": int(d.get("NRestarts", "0") or 0) if (d.get("NRestarts", "0") or "0").isdigit() else 0,
                  "resultat": d.get("Result", ""), "description": d.get("Description", "")[:80], "dernier_lancement": d.get("LastTriggerUSec", "")}
    r["services_detail"] = det
    ok, out = sh("journalctl -u ssh -u sshd --since '-1 hour' --no-pager 2>/dev/null | grep -c 'Failed password\\|Invalid user'")
    r["ssh_echecs_1h"] = int(out) if out.isdigit() else 0
    ok, out = sh("ufw status 2>/dev/null | head -1")
    r["parefeu"] = "actif" if "active" in out and "inactive" not in out else "inactif"
    if time.time() - etat.get("maj_t", 0) > 3600:
        ok, out = sh("apt list --upgradable 2>/dev/null | grep -ci security", 90)
        etat["maj_n"] = int(out) if out.isdigit() else 0
        etat["maj_t"] = time.time()
    r["maj_securite"] = etat.get("maj_n", 0)
    ok, out = sh(["ss", "-tlnH"])
    r["ports"] = sorted({l.split()[3].rsplit(":", 1)[-1] for l in out.splitlines() if len(l.split()) > 3})
    r["confinement"] = bool(etat.get("confinement"))
    # processeur en % depuis la dernière mesure
    try:
        c = [int(x) for x in open("/proc/stat").readline().split()[1:]]
        tot, repos = sum(c), c[3] + (c[4] if len(c) > 4 else 0)
        pc = etat.get("cpu")
        if pc and tot > pc[0]:
            r["cpu"] = round(100 * (1 - (repos - pc[1]) / (tot - pc[0])))
        etat["cpu"] = [tot, repos]
    except Exception:
        pass
    # programmes qui consomment le plus
    ok, out = sh("ps -eo comm,%cpu,%mem --sort=-%cpu --no-headers | head -6")
    r["processus"] = [{"nom": l.split()[0][:20], "cpu": float(l.split()[1]), "mem": float(l.split()[2])} for l in out.splitlines() if len(l.split()) >= 3]
    # qui est connecté (sessions SSH ouvertes)
    ok, out = sh("who --ips 2>/dev/null || who")
    sess = []
    for l in out.splitlines():
        p = l.split()
        if len(p) >= 4:
            de = p[-1].strip("()") if len(p) >= 5 and ("." in p[-1] or ":" in p[-1].strip("()")) else ""
            sess.append({"qui": p[0], "tty": p[1], "depuis": " ".join(p[2:4]), "de": de})
    r["sessions"] = sess[:20]
    # fail2ban : adresses bannies
    if shutil.which("fail2ban-client"):
        ok, out = sh("fail2ban-client status sshd 2>/dev/null")
        m = re.search(r"Banned IP list:\s*(.*)", out); n = re.search(r"Total banned:\s*(\d+)", out)
        r["f2b"] = {"actif": ok, "bannies": (m.group(1).split() if m else [])[:50], "total": int(n.group(1)) if n else 0}
    # attaques : adresses qui ratent le plus (1 h), avec le pays si geoiplookup est là
    ok, out = sh("journalctl -u ssh -u sshd --since '-1 hour' --no-pager 2>/dev/null | grep -oE 'from [0-9a-fA-F:.]+ port' | awk '{print $2}' | sort | uniq -c | sort -rn | head -40")
    att = []
    geo = shutil.which("geoiplookup")
    for l in out.splitlines():
        p = l.split()
        if len(p) == 2:
            pays = ""
            if geo and len(att) < 40:
                ok2, g = sh(["geoiplookup", p[1]], 5)
                m = re.search(r"Country Edition: ([A-Z0-9]{2}),", g)
                pays = m.group(1) if m and m.group(1) not in ("IP",) else ""
            att.append({"ip": p[1], "n": int(p[0]), "pays": pays})
    r["attaques"] = att
    # téléphonie (Asterisk H-DRIVER) si elle est installée sur ce serveur
    if os.path.exists(POSTE):
        ok, out = sh([POSTE, "etat"], 15)
        try:
            r["tel"] = json.loads(out) if ok else {"erreur": out[-200:]}
        except ValueError:
            r["tel"] = {"erreur": "réponse illisible"}
    r["relais"] = os.path.isdir("/var/www/hnode-relais")
    r["heure"] = int(time.time())
    return r


# ---------- sites (vérifiés par le premier serveur, chaque minute) ----------
MARQUES_ANTI_ROBOT = (b"captcha", b"challenge", b"cf-chl", b"just a moment", b"checking your browser", b"verif", b"v\xc3\xa9rif",
                      b"robot", b"bot protection", b"anti-bot", b"anubis", b"tiger", b"sgcaptcha", b"ddos")

def test_anti_robot(corps):
    c = (corps or b"")[:65536].lower()
    return any(m in c for m in MARQUES_ANTI_ROBOT)


def verifier_site(url, avant):
    import urllib.request
    from datetime import datetime, timezone
    r = {"t": int(time.time())}
    u = urlparse(url); hote = u.hostname or ""
    try:
        ips = sorted({a[4][0] for a in socket.getaddrinfo(hote, None)})
        r["ip"] = ips
        if avant.get("ip") and avant["ip"] != ips:
            r["ip_change"] = {"avant": avant["ip"], "depuis": int(time.time())}
        elif avant.get("ip_change") and time.time() - avant["ip_change"]["depuis"] < 86400:
            r["ip_change"] = avant["ip_change"]
    except Exception as e:
        r["ok"] = False; r["erreur"] = "nom introuvable"; return r
    t0 = time.time()
    # Navigateur ordinaire : certaines protections ferment la porte aux robots inconnus.
    tete = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36 HNODE-GUARD/1",
            "Accept": "text/html,*/*", "Accept-Language": "fr-FR,fr;q=0.9"}
    try:
        req = urllib.request.Request(url, headers=tete)
        with urllib.request.urlopen(req, timeout=15) as x:
            r["code"] = x.status
        r["ok"] = True
    except urllib.error.HTTPError as e:
        r["code"] = e.code; r["ok"] = e.code < 500
        try: corps = e.read(65536)
        except Exception: corps = b""
        # Page de test de sécurité (captcha, « vérification ») : le site répond, il est juste protégé.
        if e.code in (403, 409, 429, 503) and test_anti_robot(corps): r["ok"] = True; r["protege"] = True
        if not r["ok"]: r["erreur"] = "code %d" % e.code
    except Exception as e:
        r["ok"] = False; r["erreur"] = str(e)[:120]
    r["ms"] = int((time.time() - t0) * 1000)
    if u.scheme == "https":
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((hote, u.port or 443), timeout=10) as so:
                with ctx.wrap_socket(so, server_hostname=hote) as ss:
                    fin = ss.getpeercert()["notAfter"]
            r["https_jours"] = int((datetime.strptime(fin, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).timestamp() - time.time()) / 86400)
        except Exception as e:
            r["https_erreur"] = str(e)[:120]
    return r


# ---------- commandes ----------
def verif_signature(conf, c):
    cmd = c.get("cmd", "")
    if cmd not in SIMPLES and cmd not in DANGEREUSES:
        return "commande hors liste"
    if abs(time.time() - int(c.get("ts", 0))) > FENETRE:
        return "commande trop vieille"
    if c.get("serveur") != conf.get("id"):
        return "commande pour un autre serveur"
    vus = conf.setdefault("nonces", [])
    if c.get("nonce") in vus:
        return "commande déjà jouée"
    cle = conf["cle_commande"] if cmd in DANGEREUSES else conf["cle_lecture"]
    donnee = "|".join([cmd, c.get("serveur", ""), str(c.get("param", "")), str(c.get("ts", "")), str(c.get("nonce", ""))])
    with tempfile.TemporaryDirectory() as t:
        pub = os.path.join(t, "k.pem"); dat = os.path.join(t, "d"); sig = os.path.join(t, "s")
        open(pub, "w").write("-----BEGIN PUBLIC KEY-----\n" + "\n".join(cle[i:i + 64] for i in range(0, len(cle), 64)) + "\n-----END PUBLIC KEY-----\n")
        open(dat, "w").write(donnee)
        open(sig, "wb").write(base64.b64decode(c.get("sig", "")))
        ok, _ = sh(["openssl", "dgst", "-sha256", "-verify", pub, "-signature", sig, dat])
    if not ok:
        return "signature invalide"
    vus.append(c.get("nonce")); del vus[:-500]
    return None


def ip_permise(ip, conf):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.is_private or a.is_loopback or a.is_link_local:
        return False
    relais = socket.gethostbyname(urlparse(conf["relais"]).hostname)
    return ip != relais and ip not in conf.get("liste_blanche", [])


def executer(conf, etat, c):
    cmd, p = c["cmd"], str(c.get("param", "")).strip()
    if cmd == "etat_complet":
        return True, json.dumps(rapport(etat), ensure_ascii=False)
    if cmd == "maj_securite":
        return sh("DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get -y -qq upgrade", 900)
    if cmd == "vider_tmp":
        return sh("journalctl --vacuum-time=7d && apt-get clean && find /tmp -type f -atime +7 -delete; df -h /", 300)
    if cmd == "scan_ports":
        return sh(["ss", "-tlnp"])
    if cmd == "relancer_copie":
        return sh(["systemctl", "start", "--no-block", "hdriver-jumeau.service"])
    if cmd == "lancer_sauvegarde":
        return sh(["systemctl", "start", "--no-block", "hdriver-sauvegarde.service"])
    if cmd == "redemarrer_service":
        if p not in services():
            return False, "service inconnu sur ce serveur"
        return sh(["systemctl", "restart", p])
    if cmd == "redemarrer_serveur":
        return sh(["shutdown", "-r", "+1", "HNODE GUARD : redémarrage demandé"])
    if cmd == "eteindre_serveur":
        return sh(["shutdown", "-h", "+1", "HNODE GUARD : arrêt demandé"])
    if cmd in ("bloquer_ip", "debloquer_ip"):
        if not ip_permise(p, conf):
            return False, "adresse refusée (invalide, privée, relais ou liste blanche)"
        if not shutil.which("ufw"):
            return False, "pare-feu ufw absent"
        return sh(["ufw", "insert", "1", "deny", "from", p]) if cmd == "bloquer_ip" else sh(["ufw", "delete", "deny", "from", p])
    if cmd == "confinement":
        if not shutil.which("ufw"):
            return False, "pare-feu ufw absent"
        etat["confinement"] = True
        return sh("ufw allow 22/tcp && ufw allow 8443/tcp && ufw allow 51820/udp && ufw default deny incoming && ufw --force enable && ufw deny 80/tcp && ufw deny 443/tcp")
    if cmd == "journal_service":
        if p not in services():
            return False, "programme inconnu sur ce serveur"
        return sh(["journalctl", "-u", p, "-n", "200", "--no-pager", "-o", "short-iso"])
    if cmd == "journal_apache":
        return sh("tail -n 50 /var/log/apache2/error.log 2>/dev/null || tail -n 50 /var/log/nginx/error.log")
    if cmd == "journal_ssh":
        return sh("journalctl -u ssh -u sshd -n 50 --no-pager")
    if cmd == "relancer_apache":
        return sh("systemctl reload apache2 2>/dev/null || systemctl reload nginx")
    if cmd == "debannir_f2b":
        try:
            ipaddress.ip_address(p)
        except ValueError:
            return False, "adresse invalide"
        return sh(["fail2ban-client", "set", "sshd", "unbanip", p])
    if cmd == "couper_session":
        if not re.match(r"^pts/[0-9]{1,3}$", p):
            return False, "session invalide (ex. pts/0)"
        return sh(["pkill", "-KILL", "-t", p])
    if cmd == "maj_relais":
        # 28/12 19h15 : mettre à jour le RELAIS (sur le 212) sans SSH — mêmes fichiers que maj_relais.sh, vérifiés avant de remplacer
        import urllib.request
        R = "/var/www/hnode-relais"
        if not os.path.isdir(R):
            return False, "pas de relais sur ce serveur (le relais est sur le 212)"
        src = "https://raw.githubusercontent.com/haykel2209/hnode-guard-install/main/"
        for f in ("api.php", "gardien.py", "gardien_installer.sh"):
            try:
                b = urllib.request.urlopen(src + f, timeout=60).read()
            except Exception as e:
                return False, "téléchargement de %s refusé : %s" % (f, e)
            tmp = os.path.join(R, f + ".neuf"); open(tmp, "wb").write(b)
            if f.endswith(".php"):
                ok, out = sh(["php", "-l", tmp], 30)
                if not ok:
                    os.remove(tmp); return False, "api.php refusé (erreur PHP) : " + out[-200:]
            os.replace(tmp, os.path.join(R, f))
        sh("chown root:www-data %s/* && chmod 640 %s/*" % (R, R))
        return True, "Relais mis à jour (api.php, gardien, installateur). Les tunnels VPN s'allument dans 1 à 2 min."
    if cmd == "maj_gardien":
        # nouvelle version du gardien, prise sur le dépôt public d'installation (HTTPS vérifié)
        import urllib.request
        try:
            neuf = urllib.request.urlopen("https://raw.githubusercontent.com/haykel2209/hnode-guard-install/main/gardien.py", timeout=30).read()
            compile(neuf, "gardien.py", "exec")
        except Exception as e:
            return False, "téléchargement refusé : %s" % e
        open(os.path.join(DIR, "gardien.py.neuf"), "wb").write(neuf)
        os.replace(os.path.join(DIR, "gardien.py.neuf"), os.path.join(DIR, "gardien.py"))
        # la commande de téléphonie suit aussi, si elle est installée ici
        if os.path.exists(POSTE):
            try:
                tp = urllib.request.urlopen("https://raw.githubusercontent.com/haykel2209/hnode-guard-install/main/voip/hdriver-poste", timeout=30).read()
                compile(tp, "hdriver-poste", "exec")
                open(POSTE + ".neuf", "wb").write(tp); os.chmod(POSTE + ".neuf", 0o700); os.replace(POSTE + ".neuf", POSTE)
                rv = urllib.request.urlopen("https://raw.githubusercontent.com/haykel2209/hnode-guard-install/main/voip/hdriver-reveil", timeout=30).read()
                compile(rv, "hdriver-reveil", "exec")
                RV = "/usr/local/sbin/hdriver-reveil"
                open(RV + ".neuf", "wb").write(rv); os.chmod(RV + ".neuf", 0o750); sh(["chown", "root:asterisk", RV + ".neuf"]); os.replace(RV + ".neuf", RV)
                sh(["install", "-d", "-o", "asterisk", "-g", "asterisk", "-m", "700", "/var/lib/asterisk/hdriver"])
                sh([sys.executable, "-c", "import importlib.machinery as m,importlib.util as u;l=m.SourceFileLoader('hp','%s');s=u.spec_from_loader('hp',l);x=u.module_from_spec(s);l.exec_module(x);x.ecrire_conf(x.charger())" % POSTE], 60)
            except Exception:
                pass
        if not shutil.which("geoiplookup"):
            sh("DEBIAN_FRONTEND=noninteractive apt-get install -y -qq geoip-bin geoip-database", 300)
        return True, "gardien mis à jour (%d octets)" % len(neuf)
    if cmd.startswith("tel_"):
        if not os.path.exists(POSTE):
            return False, "pas de téléphonie sur ce serveur"
        if cmd == "tel_firebase":
            # clé serveur Firebase collée par Haykel dans HNODE GUARD : rangée lisible par Asterisk seulement, jamais renvoyée
            try:
                j = json.loads(p)
                assert j.get("type") == "service_account" and re.match(r"^[a-z0-9-]{4,40}$", j.get("project_id", ""))
                assert "PRIVATE KEY" in j.get("private_key", "") and "@" in j.get("client_email", "")
            except Exception:
                return False, "ce n'est pas une clé de compte de service Firebase"
            f = "/etc/asterisk/keys/firebase.json"
            fd = os.open(f + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
            os.write(fd, json.dumps({k: j[k] for k in ("type", "project_id", "private_key", "client_email", "token_uri")}).encode()); os.close(fd)
            sh(["chown", "root:asterisk", f + ".tmp"]); os.replace(f + ".tmp", f)
            return True, "clé Firebase rangée sur ce serveur (projet %s)" % j["project_id"]
        if cmd == "tel_synchro":
            # adresse de la console + clé de synchro (créée dans console › Téléphonie) : les numéros des tablettes viennent de la console
            url, _, cle = p.partition("|")
            url, cle = url.strip(), cle.strip()
            if not re.match(r"^https://[A-Za-z0-9.-]+(/[A-Za-z0-9._/-]*)?$", url) or not re.match(r"^[0-9a-f]{48}$", cle):
                return False, "adresse https de la console ou clé de synchro invalide"
            f = "/etc/hdriver-voip/synchro.json"
            fd = os.open(f + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.write(fd, json.dumps({"url": url, "cle": cle}).encode()); os.close(fd); os.replace(f + ".tmp", f)
            ok, out = sh([POSTE, "synchro"], 60)
            return ok, ("synchro avec la console en place. " + out.strip())[:400] if ok else "clé posée, mais la console ne répond pas : " + out[-200:]
        if cmd == "tel_journal":
            return sh("tail -n 60 /var/log/asterisk/messages.log 2>/dev/null | cut -c1-160 | tail -c 1800", 20)
        n, _, nom = p.partition("|")
        if not NUMERO.match(n):
            return False, "numéro refusé (3 à 9 chiffres, sans 0 devant)"
        if cmd == "tel_supprimer":
            return sh([POSTE, "supprimer", n], 30)
        if cmd == "tel_ajouter":
            nom = re.sub(r"[^\w '.-]", "", nom, flags=re.UNICODE).strip()[:30]
            if not nom:
                return False, "nom manquant"
            ok, out = sh([POSTE, "ajouter", n, nom, "--json"], 40)
        elif cmd == "tel_qr":
            ok, out = sh([POSTE, "qr", n, "--json"], 40)
        else:
            ok, out = sh([POSTE, "manuel", n, "--json"], 20)
        if not ok:
            return False, out[-300:]
        try:
            j = json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return False, "réponse illisible"
        texte = ("Réglage à la main prêt pour " if cmd == "tel_manuel" else "QR prêt pour ") + n
        return True, {"texte": texte, "secret": json.dumps(j, ensure_ascii=False)}
    # Haykel 28/12 19h08 : SSH coupé quand il ne s'en sert pas (le gardien, lui, continue sans SSH).
    # « Rouvrir » = 1 heure seulement, puis le serveur le recoupe tout seul.
    if cmd == "ssh_couper":
        sh("systemctl stop hnode-ssh-fermer.timer hnode-ssh-fermer.service 2>/dev/null; true")
        sh("systemctl disable --now ssh.socket 2>/dev/null; systemctl disable --now ssh.service 2>/dev/null; systemctl disable --now sshd.service 2>/dev/null; true")
        ok, out = sh("systemctl is-active ssh.service sshd.service ssh.socket 2>/dev/null | grep -c '^active' || true")
        return (out.strip() == "0"), ("SSH coupé : plus aucune connexion SSH possible. Le gardien continue de veiller." if out.strip() == "0" else "SSH encore actif, à vérifier")
    if cmd == "ssh_ouvrir":
        ok, out = sh("systemctl enable --now ssh.service 2>/dev/null || systemctl enable --now sshd.service")
        sh("systemctl stop hnode-ssh-fermer.timer 2>/dev/null; systemd-run --on-active=3600 --unit=hnode-ssh-fermer /bin/sh -c 'systemctl disable --now ssh.socket ssh.service sshd.service 2>/dev/null; true'")
        return ok, ("SSH ouvert pour 1 heure, puis recoupé tout seul." if ok else out[-300:])
    if cmd == "vpn_installer":
        return vpn_installer(conf)
    if cmd == "vpn_etat":
        e = vpn_etat()
        return (True, json.dumps(e)) if e is not None else (False, "tunnel pas allumé sur ce serveur")
    if cmd == "vpn_tester":
        e = vpn_etat()
        if e is None:
            return False, "tunnel pas allumé sur ce serveur"
        r = []
        for a in e:
            ok, _ = sh(["ping", "-c", "2", "-W", "2", a], 15)
            r.append("%s : %s" % (a, "répond" if ok else "ne répond pas"))
        return all("répond" in x and "ne" not in x for x in r), "\n".join(r) or "aucun voisin"
    if cmd == "vpn_relancer":
        if not os.path.exists(WG_CONF):
            return False, "tunnel pas installé"
        return sh(["systemctl", "restart", "wg-quick@hnode"], 60)
    if cmd == "fin_confinement":
        etat["confinement"] = False
        return sh("ufw delete deny 80/tcp; ufw delete deny 443/tcp; ufw allow 80/tcp && ufw allow 443/tcp")
    return False, "pas encore disponible sur ce serveur (prochaine version)"


# ---------- VPN entre les serveurs (WireGuard, maillage) — étape 1 : le tunnel, sans rien fermer ----------
WG_DIR = "/etc/wireguard"
WG_CLE = os.path.join(WG_DIR, "hnode.key")
WG_CONF = os.path.join(WG_DIR, "hnode.conf")
WG_PORT = 51820
B64 = re.compile(r"^[A-Za-z0-9+/]{42,43}=$")


def wg_pub():
    if not os.path.exists(WG_CLE) or not shutil.which("wg"):
        return ""
    ok, out = sh("wg pubkey < %s" % WG_CLE, 10)
    return out.strip() if ok and B64.match(out.strip()) else ""


def vpn_installer(conf):
    if not shutil.which("wg"):
        ok, out = sh("DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wireguard-tools", 600)
        if not ok:
            return False, "installation de WireGuard ratée : " + out[-300:]
    os.makedirs(WG_DIR, exist_ok=True); os.chmod(WG_DIR, 0o700)
    if not os.path.exists(WG_CLE):
        ok, cle = sh(["wg", "genkey"], 10)
        if not ok:
            return False, "clé non créée"
        fd = os.open(WG_CLE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, (cle.strip() + "\n").encode()); os.close(fd)
    if shutil.which("ufw"):
        sh(["ufw", "allow", "%d/udp" % WG_PORT])
    conf["vpn"] = True
    return True, "WireGuard prêt. Le tunnel s'allume tout seul dès que les autres serveurs sont prêts (1 à 2 min). Rien n'est fermé."


def vpn_appliquer(maille):
    """Écrit la config du tunnel à partir de la liste donnée par le relais, et l'allume. Ne ferme aucune porte."""
    moi = str(maille.get("moi", ""))
    try:
        ipaddress.ip_address(moi)
    except ValueError:
        return
    cle = open(WG_CLE).read().strip()
    lignes = ["# HNODE GUARD : écrit par le gardien, ne pas modifier à la main", "[Interface]",
              "Address = %s/24" % moi, "ListenPort = %d" % WG_PORT, "PrivateKey = %s" % cle]
    for pr in maille.get("pairs", [])[:50]:
        pub, ip, addr = str(pr.get("pub", "")), str(pr.get("ip", "")), str(pr.get("addr", ""))
        try:
            ipaddress.ip_address(ip); ipaddress.ip_address(addr)
        except ValueError:
            continue
        if not B64.match(pub):
            continue
        lignes += ["", "[Peer]", "PublicKey = %s" % pub, "Endpoint = %s:%d" % (ip, WG_PORT),
                   "AllowedIPs = %s/32" % addr, "PersistentKeepalive = 25"]
    neuf = "\n".join(lignes) + "\n"
    avant = open(WG_CONF).read() if os.path.exists(WG_CONF) else ""
    if neuf == avant and os.path.exists("/sys/class/net/hnode"):
        return
    fd = os.open(WG_CONF, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, neuf.encode()); os.close(fd)
    if os.path.exists("/sys/class/net/hnode"):
        sh(["bash", "-c", "wg syncconf hnode <(wg-quick strip hnode)"], 30)
    else:
        sh(["systemctl", "enable", "--now", "wg-quick@hnode"], 60)


def vpn_etat():
    """Pour chaque voisin : secondes depuis le dernier échange (None = jamais)."""
    if not os.path.exists("/sys/class/net/hnode"):
        return None
    ok, out = sh(["wg", "show", "hnode", "latest-handshakes"], 10)
    ok2, ips = sh(["wg", "show", "hnode", "allowed-ips"], 10)
    if not ok or not ok2:
        return None
    addr = {l.split()[0]: l.split()[1].split("/")[0] for l in ips.splitlines() if len(l.split()) > 1}
    res, now = {}, time.time()
    for l in out.splitlines():
        x = l.split()
        if len(x) == 2:
            t = int(x[1])
            res[addr.get(x[0], x[0][:8])] = None if t == 0 else int(now - t)
    return res


F2B_JAIL = "/etc/fail2ban/jail.d/hnode-progressif.conf"
F2B_BASE = "/etc/fail2ban/fail2ban.d/hnode-progressif.local"

def f2b_progressif(conf, freres):
    """Bannissement qui grossit : 10 min, 1 h, 1 jour, 1 semaine. Jamais définitif.
    Les serveurs HNODE (et le relais) ne se bannissent jamais entre eux."""
    if not shutil.which("fail2ban-client") or not os.path.isdir("/etc/fail2ban/jail.d"):
        return
    ips = ["127.0.0.1/8", "::1"]
    for x in freres + conf.get("liste_blanche", []):
        try:
            ips.append(str(ipaddress.ip_address(x)))
        except ValueError:
            pass
    jail = ("# HNODE GUARD : écrit par le gardien\n[DEFAULT]\nbantime = 10m\nbantime.increment = true\n"
            "bantime.multipliers = 1 6 144 1008\nbantime.maxtime = 1w\nignoreip = %s\n" % " ".join(sorted(set(ips))))
    base = "# HNODE GUARD : garder l'historique 8 jours pour le bannissement progressif\n[Definition]\ndbpurgeage = 8d\n"
    avant = {f: (open(f).read() if os.path.exists(f) else None) for f in (F2B_JAIL, F2B_BASE)}
    if avant[F2B_JAIL] == jail and avant[F2B_BASE] == base:
        return
    os.makedirs(os.path.dirname(F2B_BASE), exist_ok=True)
    open(F2B_JAIL, "w").write(jail); open(F2B_BASE, "w").write(base)
    ok, _ = sh(["fail2ban-client", "-t"], 60)
    if ok:
        ok, _ = sh(["fail2ban-client", "reload"], 60)
    if not ok:  # on remet comme avant, fail2ban ne doit jamais tomber à cause de nous
        for f, v in avant.items():
            if v is None:
                if os.path.exists(f):
                    os.remove(f)
            else:
                open(f, "w").write(v)
        sh(["fail2ban-client", "reload"], 60)


def tourner():
    conf = lire(CONF, {})
    if not conf.get("id"):
        print("gardien pas inscrit"); return
    etat = lire(ETAT, {})
    if os.path.exists("/etc/hdriver-voip/synchro.json") and os.path.exists(POSTE):
        try:
            sh([POSTE, "synchro"], 45)   # numéros des tablettes : la console est la référence (chaque minute)
        except Exception:
            pass
    r = rapport(etat)
    env = {"id": conf["id"], "jeton": conf["jeton"], "rapport": r, "sites": etat.pop("sites_res", {})}
    if conf.get("vpn"):
        env["wg_pub"] = wg_pub()
        try:
            r["vpn"] = vpn_etat()
            if r["vpn"] is None:
                r["vpn_attente"] = True   # WireGuard installé, tunnel pas encore allumé (attend le relais / les autres serveurs)
        except Exception:
            pass
    rep = appel(conf, "rapport", env)
    if conf.get("vpn") and isinstance(rep.get("maille"), dict) and env.get("wg_pub"):
        try:
            vpn_appliquer(rep["maille"])
        except Exception:
            pass
    if rep.get("sites"):
        avant = etat.get("sites_avant", {})
        res = {u: verifier_site(u, avant.get(u, {})) for u in rep["sites"][:40]}
        etat["sites_avant"] = res; etat["sites_res"] = res
    try:
        f2b_progressif(conf, rep.get("freres", []))
    except Exception:
        pass
    # le téléphone a pu changer de clés : on suit le relais
    for k in ("cle_lecture", "cle_commande"):
        if rep.get(k):
            conf[k] = rep[k]
    for c in rep.get("commandes", []):
        refus = verif_signature(conf, c)
        ok, texte = (False, "refusée : " + refus) if refus else executer(conf, etat, c)
        res = {"id": conf["id"], "jeton": conf["jeton"], "cmd": c.get("cmd", ""), "ok": ok, "nonce": str(c.get("nonce", ""))}
        if isinstance(texte, dict):
            res["texte"] = texte["texte"]; res["secret"] = texte["secret"]
        else:
            res["texte"] = texte
        appel(conf, "resultat", res)
    ecrire(CONF, conf); ecrire(ETAT, etat)


def inscrire():
    conf = lire(CONF, {})
    if conf.get("id"):
        print("déjà inscrit"); return
    rep = appel(conf, "inscrire", {"invite": conf.get("invite", ""), "nom": conf.get("nom", socket.gethostname())})
    if not rep.get("id"):
        sys.exit("inscription refusée : " + str(rep.get("erreur")))
    conf.update({"id": rep["id"], "jeton": rep["jeton"], "cle_lecture": rep.get("cle_lecture", ""), "cle_commande": rep.get("cle_commande", "")})
    conf.pop("invite", None)
    ecrire(CONF, conf)
    print("inscrit :", conf["nom"])


if __name__ == "__main__":
    {"inscrire": inscrire, "tourner": tourner}.get(sys.argv[1] if len(sys.argv) > 1 else "tourner", tourner)()
