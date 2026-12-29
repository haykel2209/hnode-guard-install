<?php
/**
 * HNODE GUARD — relais (sur le serveur principal).
 * Reçoit les rapports des gardiens, les donne au téléphone, transmet les commandes signées.
 * Aucune donnée en clair : HTTPS avec certificat épinglé par l'appli et par les gardiens.
 */
declare(strict_types=1);
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

const D = '/opt/hnode-relais';           // données, hors du dossier web
const FENETRE = 300;                      // une demande signée vaut 5 minutes
const SIMPLES = ['etat_complet','ssh_tunnel_garder','maj_securite','vider_tmp','vider_cache_site','maintenance_site','renouveler_https','scan_antivirus','audit_anssi','scan_ports','debloquer_ip','vpn_etat','vpn_tester','vpn_relancer','relancer_copie','lancer_sauvegarde','tester_restauration','journal_apache','journal_ssh','relancer_apache','debannir_f2b','journal_service','tel_journal'];
const SITES_DEFAUT = ['https://h-driver.fr','https://app.h-driver.fr','https://nodeway.h-driver.fr','https://nodusway.fr','https://hwatch.fr','https://roulezpourmoi.fr','https://chauffeurvtcbordeaux.fr','https://cloud.haykelbrini.eu','https://licences.haykelbrini.eu','https://batinode.nodusway.fr'];
const DANGEREUSES = ['fermer_bases','ssh_tunnel_seul','ssh_tunnel_ouvrir','redemarrer_service','redemarrer_serveur','eteindre_serveur','restaurer_site_hier','bloquer_ip','bloquer_pays','couper_sessions_admin','changer_cles','vpn_ajouter','vpn_retirer','vpn_changer_cles','basculer_jumeau','revenir_principal','confinement','fin_confinement','couper_session','maj_gardien','tel_ajouter','tel_qr','tel_manuel','tel_supprimer','vpn_installer','tel_firebase','tel_synchro','ssh_couper','ssh_ouvrir','maj_relais'];

function lire(string $f, $defaut = []) { $p = D . "/$f.json"; return is_file($p) ? (json_decode((string)file_get_contents($p), true) ?? $defaut) : $defaut; }
function ecrire(string $f, $v): void { $p = D . "/$f.json"; file_put_contents("$p.tmp", json_encode($v, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX); rename("$p.tmp", $p); }
function fin(int $code, array $r): void { http_response_code($code); echo json_encode($r, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES); exit; }
function journal(string $quoi): void { $l = date('c') . ' ' . $quoi . "\n"; $prec = lire('journal_dernier', ['h' => '']); $h = hash('sha256', $prec['h'] . $l); file_put_contents(D . '/journal.log', $h . ' ' . $l, FILE_APPEND | LOCK_EX); ecrire('journal_dernier', ['h' => $h]); }
function pem(string $b64): string { return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(preg_replace('/[^A-Za-z0-9+\/=]/', '', $b64), 64, "\n") . "-----END PUBLIC KEY-----\n"; }
function verif(string $pub, string $donnee, string $sigB64): bool { $s = base64_decode($sigB64, true); return $s !== false && openssl_verify($donnee, $s, pem($pub), OPENSSL_ALGO_SHA256) === 1; }
function verrou_essais(): void { $e = lire('essais', ['n' => 0, 't' => 0]); if ($e['n'] >= 5 && time() - $e['t'] < 3600) fin(429, ['erreur' => 'trop d\'essais, attendre 1 heure']); }
function essai_rate(): void { $e = lire('essais', ['n' => 0, 't' => 0]); if (time() - $e['t'] > 3600) $e['n'] = 0; $e['n']++; $e['t'] = time(); ecrire('essais', $e); }

$a = (string)($_GET['a'] ?? '');
$corps = (string)file_get_contents('php://input');
$j = json_decode($corps, true) ?: [];
$conf = lire('config');
$tel = lire('telephone');

/** Le téléphone signe chaque demande avec sa clé de lecture (sans empreinte). */
function telephone_obligatoire(array $tel, string $a, string $corps): void {
    if (empty($tel['lecture'])) fin(403, ['erreur' => 'pas appairé']);
    $ts = (int)($_SERVER['HTTP_X_HG_TS'] ?? 0); $sig = (string)($_SERVER['HTTP_X_HG_SIG'] ?? '');
    if (abs(time() - $ts) > FENETRE) fin(401, ['erreur' => 'heure du téléphone incorrecte']);
    if (!verif($tel['lecture'], $ts . "\n" . $a . "\n" . hash('sha256', $corps), $sig)) fin(401, ['erreur' => 'signature refusée']);
}

/** Un gardien s'identifie avec son jeton personnel. */
function gardien_obligatoire(array $j): array {
    $srv = lire('serveurs'); $id = (string)($j['id'] ?? '');
    if (!isset($srv[$id]) || !hash_equals($srv[$id]['jeton'], (string)($j['jeton'] ?? ''))) fin(401, ['erreur' => 'gardien inconnu']);
    return [$srv, $id];
}

function maille(array $srv, string $id): ?array {
    if (empty($srv[$id]['wg_n'])) return null;
    $p = [];
    foreach ($srv as $k => $s) if ($k !== $id && !empty($s['wg_pub']) && !empty($s['wg_n']) && filter_var($s['ip'] ?? '', FILTER_VALIDATE_IP)) $p[] = ['pub' => $s['wg_pub'], 'ip' => $s['ip'], 'addr' => '10.10.0.' . (int)$s['wg_n']];
    return ['moi' => '10.10.0.' . (int)$srv[$id]['wg_n'], 'pairs' => $p];
}
function console_lire(string $u, string $k): array {
    $ctx = stream_context_create(['http' => ['timeout' => 15, 'ignore_errors' => true, 'header' => "User-Agent: HNODE-GUARD-relais\r\n"], 'ssl' => ['verify_peer' => true, 'verify_peer_name' => true]]);
    $t = @file_get_contents($u . '?cle=' . rawurlencode($k), false, $ctx);
    if ($t === false) return ['erreur' => 'console injoignable'];
    $j = json_decode($t, true); if (!is_array($j)) return ['erreur' => 'réponse illisible de la console'];
    return $j;
}

/** Historique : une mesure par minute sur 24 h, une par heure sur 7 jours. */
function histo_ajouter(string $f, array $point): void {
    $h = lire($f, ['m' => [], 'h' => []]); $t = (int)$point[0];
    $der = end($h['m']); if ($der && $t - (int)$der[0] < 50) return; // déjà une mesure cette minute
    $h['m'][] = $point; $h['m'] = array_values(array_filter($h['m'], fn($p) => $p[0] > $t - 86400));
    $heure = intdiv($t, 3600) * 3600; $dh = end($h['h']);
    if (!$dh || (int)$dh[0] !== $heure) $h['h'][] = array_merge([$heure], array_slice($point, 1));
    else { $n = (int)($dh['n'] ?? 1); $moy = [$heure]; for ($i = 1; $i < count($point); $i++) $moy[] = round((($dh[$i] ?? 0) * $n + $point[$i]) / ($n + 1), 1); $moy['n'] = $n + 1; $h['h'][count($h['h']) - 1] = $moy; }
    $h['h'] = array_values(array_filter($h['h'], fn($p) => $p[0] > $t - 7 * 86400));
    ecrire($f, $h);
}
function histo_site(string $u, array $v): void {
    $f = 'site_' . substr(hash('sha256', $u), 0, 16); $h = lire($f, ['m' => [], 'j' => []]); $t = (int)($v['t'] ?? time());
    $ok = !empty($v['ok']) || !empty($v['protege']);
    $h['m'][] = [$t, (int)($v['ms'] ?? 0), $ok ? 1 : 0]; $h['m'] = array_values(array_filter($h['m'], fn($p) => $p[0] > $t - 86400));
    $j = date('Y-m-d', $t); $h['j'][$j] = [($h['j'][$j][0] ?? 0) + ($ok ? 1 : 0), ($h['j'][$j][1] ?? 0) + 1];
    ksort($h['j']); $h['j'] = array_slice($h['j'], -30, null, true);
    ecrire($f, $h);
}
function resume_site(string $u): array {
    $h = lire('site_' . substr(hash('sha256', $u), 0, 16), ['m' => [], 'j' => []]);
    $jours = []; $ok = 0; $tot = 0;
    foreach ($h['j'] as $j => [$a, $b]) { $jours[] = $b ? round(100 * $a / $b, 1) : 100; $ok += $a; $tot += $b; }
    return ['dispo30' => $tot ? round(100 * $ok / $tot, 2) : null, 'jours' => $jours, 'ms48' => array_map(fn($p) => $p[1], array_slice($h['m'], -48))];
}

switch ($a) {
case 'appairer': // une seule fois : le téléphone donne ses deux clés publiques
    verrou_essais();
    if (!empty($tel['lecture'])) fin(409, ['erreur' => 'déjà appairé (retirer le téléphone sur le serveur pour recommencer)']);
    if (!hash_equals((string)($conf['code'] ?? ''), (string)($j['code'] ?? ''))) { essai_rate(); fin(403, ['erreur' => 'code faux']); }
    if (empty($j['lecture']) || empty($j['commande'])) fin(400, ['erreur' => 'clés manquantes']);
    ecrire('telephone', ['lecture' => $j['lecture'], 'commande' => $j['commande'], 'depuis' => date('c')]);
    unset($conf['code']); ecrire('config', $conf);
    journal('téléphone appairé');
    fin(200, ['ok' => true]);

case 'etat':
    telephone_obligatoire($tel, $a, $corps);
    $srv = lire('serveurs'); $out = [];
    foreach ($srv as $id => $s) { unset($s['jeton']); $s['id'] = $id; $s['en_ligne'] = (time() - (int)($s['vu'] ?? 0)) < 180;
        $h = lire('hist_' . preg_replace('/[^a-f0-9]/', '', $id), ['m' => []]); $s['spark'] = array_map(fn($p) => $p[1], array_slice($h['m'], -60)); $out[] = $s; }
    $sites = lire('sites', SITES_DEFAUT); $se = lire('sites_etat');
    fin(200, ['serveurs' => $out, 'resultats' => array_slice(lire('resultats'), -30), 'sites' => array_map(fn($u) => ['url' => $u] + ($se[$u] ?? []) + resume_site($u), $sites), 'heure' => time()]);

case 'historique': // courbes d'un serveur : direct (30 min), 1h, 24h (minutes) ou 7j (heures)
    telephone_obligatoire($tel, $a, $corps);
    $id = preg_replace('/[^a-f0-9]/', '', (string)($j['id'] ?? '')); $per = (string)($j['periode'] ?? '24h');
    $h = lire('hist_' . $id, ['m' => [], 'h' => []]);
    $duree = ['direct' => 1800, '1h' => 3600, '24h' => 86400][$per] ?? 86400; $depuis = time() - $duree;
    $pts = $per === '7j' ? $h['h'] : array_values(array_filter($h['m'], fn($p) => $p[0] > $depuis));
    if (count($pts) > 300) { $pas = (int)ceil(count($pts) / 300); $pts = array_values(array_filter($pts, fn($k) => $k % $pas === 0, ARRAY_FILTER_USE_KEY)); }
    fin(200, ['periode' => $per, 'colonnes' => ['t', 'cpu', 'memoire', 'disque', 'entrant', 'sortant', 'ssh'], 'points' => array_map(fn($p) => array_values(array_filter($p, fn($k) => $k !== 'n', ARRAY_FILTER_USE_KEY)), $pts)]);

case 'ligne': // ligne à coller sur un nouveau serveur (jeton valable 1 heure)
    telephone_obligatoire($tel, $a, $corps);
    $t = bin2hex(random_bytes(16)); $inv = lire('invitations'); $inv[$t] = time() + 3600; ecrire('invitations', $inv);
    $hote = (string)($conf['adresse'] ?? $_SERVER['SERVER_ADDR']);
    $pin = (string)($conf['pin_curl'] ?? '');
    fin(200, ['ligne' => "curl -fsSk --pinnedpubkey 'sha256//$pin' 'https://$hote:8443/?a=installer&t=$t' | sudo bash", 'valable' => '1 heure']);

case 'installer': // script du gardien, avec son jeton d'invitation
    $t = (string)($_GET['t'] ?? ''); $inv = lire('invitations');
    if (!isset($inv[$t]) || $inv[$t] < time()) { header('Content-Type: text/plain'); echo "echo 'Invitation expirée : redemande une ligne dans HNODE GUARD.'; exit 1\n"; exit; }
    header('Content-Type: text/plain; charset=utf-8');
    $hote = (string)($conf['adresse'] ?? $_SERVER['SERVER_ADDR']);
    $script = (string)file_get_contents(__DIR__ . '/gardien_installer.sh');
    echo strtr($script, ['@@RELAIS@@' => "https://$hote:8443/", '@@INVITE@@' => $t, '@@PIN@@' => (string)($conf['pin_sha256'] ?? ''), '@@PINCURL@@' => (string)($conf['pin_curl'] ?? '')]);
    exit;

case 'demande': // un nouveau serveur demande à entrer ; il affiche un QR que le téléphone scanne
    $dm = lire('demandes'); foreach ($dm as $k => $v) if ($v['exp'] < time()) unset($dm[$k]);
    if (count($dm) > 20) fin(429, ['erreur' => 'trop de demandes en cours']);
    $d = bin2hex(random_bytes(8)); $c = strtoupper(bin2hex(random_bytes(3)));
    $dm[$d] = ['code' => $c, 'nom' => mb_substr(preg_replace('/[^\p{L}\p{N} ._-]/u', '', (string)($j['nom'] ?? 'serveur')), 0, 40), 'exp' => time() + 900, 'invite' => null];
    ecrire('demandes', $dm);
    fin(200, ['d' => $d, 'code' => $c]);

case 'attente': // le nouveau serveur attend l'accord du téléphone
    $dm = lire('demandes'); $d = (string)($_GET['d'] ?? '');
    if (!isset($dm[$d]) || $dm[$d]['exp'] < time()) fin(404, ['erreur' => 'demande expirée']);
    if (!hash_equals($dm[$d]['code'], (string)($_GET['c'] ?? ''))) fin(403, ['erreur' => 'code faux']);
    if (!$dm[$d]['invite']) fin(202, ['attente' => true]);
    $inv = $dm[$d]['invite']; unset($dm[$d]); ecrire('demandes', $dm);
    fin(200, ['invite' => $inv, 'pin' => (string)($conf['pin_sha256'] ?? ''), 'pin_curl' => (string)($conf['pin_curl'] ?? '')]);

case 'approuver': // le téléphone a scanné le QR et posé l'empreinte
    telephone_obligatoire($tel, $a, $corps);
    $d = (string)($j['d'] ?? ''); $c = (string)($j['code'] ?? ''); $ts = (int)($j['ts'] ?? 0);
    if (abs(time() - $ts) > FENETRE) fin(401, ['erreur' => 'trop vieux']);
    if (!verif($tel['commande'] ?? '', "approuver|$d|$c|$ts", (string)($j['sig'] ?? ''))) fin(401, ['erreur' => 'empreinte obligatoire']);
    $dm = lire('demandes');
    if ($d === '') { // code court tapé à la main (caméra en panne) : on retrouve la demande par son code
        foreach ($dm as $k => $v) if ($v['exp'] >= time() && !$v['invite'] && hash_equals($v['code'], $c)) { $d = (string)$k; break; }
    }
    if (!isset($dm[$d]) || $dm[$d]['exp'] < time() || !hash_equals($dm[$d]['code'], $c)) fin(404, ['erreur' => 'demande inconnue ou expirée']);
    $t = bin2hex(random_bytes(16)); $inv = lire('invitations'); $inv[$t] = time() + 900; ecrire('invitations', $inv);
    $dm[$d]['invite'] = $t; ecrire('demandes', $dm);
    journal("serveur approuvé : {$dm[$d]['nom']}");
    fin(200, ['ok' => true, 'nom' => $dm[$d]['nom']]);

case 'site_ajouter':
case 'site_retirer':
    telephone_obligatoire($tel, $a, $corps);
    $u = trim((string)($j['url'] ?? ''));
    if (!preg_match('~^https?://[a-z0-9.-]+(:[0-9]+)?(/[^\s]*)?$~i', $u)) fin(400, ['erreur' => 'adresse de site invalide']);
    $sites = lire('sites', SITES_DEFAUT);
    if ($a === 'site_ajouter') { if (!in_array($u, $sites, true)) $sites[] = $u; } else { $sites = array_values(array_filter($sites, fn($x) => $x !== $u)); }
    ecrire('sites', $sites); journal("$a $u");
    fin(200, ['ok' => true, 'sites' => $sites]);

case 'gardien_py':
    header('Content-Type: text/plain; charset=utf-8'); readfile(__DIR__ . '/gardien.py'); exit;

case 'inscrire': // le gardien échange son invitation contre un jeton personnel
    $t = (string)($j['invite'] ?? ''); $inv = lire('invitations');
    if (!isset($inv[$t]) || $inv[$t] < time()) fin(403, ['erreur' => 'invitation expirée']);
    unset($inv[$t]); ecrire('invitations', $inv);
    $srv = lire('serveurs'); $id = substr(bin2hex(random_bytes(6)), 0, 12); $jeton = bin2hex(random_bytes(24));
    $srv[$id] = ['nom' => mb_substr(preg_replace('/[^\p{L}\p{N} ._-]/u', '', (string)($j['nom'] ?? 'serveur')), 0, 40), 'jeton' => $jeton, 'depuis' => date('c'), 'vu' => 0];
    ecrire('serveurs', $srv); journal("serveur inscrit : {$srv[$id]['nom']}");
    fin(200, ['id' => $id, 'jeton' => $jeton, 'cle_lecture' => $tel['lecture'] ?? '', 'cle_commande' => $tel['commande'] ?? '']);

case 'rapport': // le gardien envoie son état et reçoit ses commandes en attente
    [$srv, $id] = gardien_obligatoire($j);
    $srv[$id]['rapport'] = is_array($j['rapport'] ?? null) ? $j['rapport'] : [];
    $srv[$id]['vu'] = time();
    $ipg = (string)($_SERVER['REMOTE_ADDR'] ?? ''); if (filter_var($ipg, FILTER_VALIDATE_IP)) $srv[$id]['ip'] = $ipg;
    // VPN (maillage WireGuard) : on garde la clé publique du serveur et on lui donne son adresse dans le tunnel (10.10.0.N)
    $wp = (string)($j['wg_pub'] ?? '');
    if (preg_match('#^[A-Za-z0-9+/]{42,43}=$#', $wp)) {
        $srv[$id]['wg_pub'] = $wp;
        if (empty($srv[$id]['wg_n'])) { $pris = array_map(fn($s) => (int)($s['wg_n'] ?? 0), $srv); $n = 2; while (in_array($n, $pris, true) && $n < 250) $n++; $srv[$id]['wg_n'] = $n; }
    }
    ecrire('serveurs', $srv);
    $rp = $srv[$id]['rapport'];
    histo_ajouter('hist_' . preg_replace('/[^a-f0-9]/', '', $id), [time(), (float)($rp['cpu'] ?? 0), (float)($rp['memoire'] ?? 0), (float)($rp['disque'] ?? 0), (float)($rp['entrant_ko_s'] ?? 0), (float)($rp['sortant_ko_s'] ?? 0), (float)($rp['ssh_echecs_1h'] ?? 0)]);
    if (is_array($j['sites'] ?? null)) { $se = lire('sites_etat'); foreach ($j['sites'] as $u => $v) if (is_array($v)) { $se[(string)$u] = $v; histo_site((string)$u, $v); } ecrire('sites_etat', $se); }
    // 28/12 23h40 — ROUGE → MAIL (au plus 1 par 30 min et par sujet)
    try {
        $rouges = [];
        foreach ($srv as $sid => $s_) if ($sid !== $id && !empty($s_['vu']) && time() - (int)$s_['vu'] > 300) $rouges['muet_' . $sid] = ($s_['nom'] ?? $sid) . ' ne répond plus depuis ' . intdiv(time() - (int)$s_['vu'], 60) . ' min';
        $sc = $rp['securite']['clamav'] ?? []; if ((int)($sc['dernier_scan']['infectes'] ?? 0) > 0) $rouges['virus_' . $id . '_' . (int)($sc['dernier_scan']['fin'] ?? 0)] = ($srv[$id]['nom'] ?? $id) . ' : ' . (int)$sc['dernier_scan']['infectes'] . ' fichier(s) infecté(s), mis en quarantaine';
        foreach ((array)($rp['protection_auto'] ?? []) as $pa) if (time() - (int)($pa['t'] ?? 0) < 600) $rouges['auto_' . $id . '_' . (int)$pa['t']] = ($srv[$id]['nom'] ?? $id) . ' : ' . (string)($pa['quoi'] ?? '');
        $al = lire('alerte'); $dest = (string)($al['mail'] ?? '');
        if ($rouges && $dest !== '') {
            $vus = array_filter(lire('alerte_vus'), fn($t) => time() - (int)$t < 86400); $nv = [];
            foreach ($rouges as $k => $txt) if (time() - (int)($vus[$k] ?? 0) > 1800) { $nv[] = $txt; $vus[$k] = time(); }
            if ($nv) { @mail($dest, 'HNODE GUARD : ROUGE', implode("\n", $nv) . "\n\n" . date('d/m/Y H:i'), 'From: hnode-guard@' . (gethostname() ?: 'relais')); ecrire('alerte_vus', $vus); journal('mail rouge : ' . count($nv)); }
        }
    } catch (Throwable $e) { }
    $premier = array_key_first($srv);
    $file = lire('file'); $mes = $file[$id] ?? []; unset($file[$id]); ecrire('file', $file);
    $freres = array_values(array_unique(array_filter(array_map(fn($s) => (string)($s['ip'] ?? ''), $srv))));
    $ipr = (string)($_SERVER['SERVER_ADDR'] ?? ''); if (filter_var($ipr, FILTER_VALIDATE_IP)) $freres[] = $ipr;
    fin(200, ['commandes' => $mes, 'cle_lecture' => $tel['lecture'] ?? '', 'cle_commande' => $tel['commande'] ?? '', 'sites' => $id === $premier ? lire('sites', SITES_DEFAUT) : [], 'freres' => array_values(array_unique($freres)), 'maille' => maille($srv, $id)]);

case 'resultat':
    [$srv, $id] = gardien_obligatoire($j);
    $nonce = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($j['nonce'] ?? ''));
    if ($nonce !== '' && isset($j['secret']) && is_string($j['secret'])) {
        $sec = array_filter(lire('secrets'), fn($x) => time() - (int)($x['t'] ?? 0) < 900);
        $sec[$nonce] = ['t' => time(), 'v' => mb_substr($j['secret'], 0, 2000)]; ecrire('secrets', $sec); @chmod(D . '/secrets.json', 0600);
    }
    $r = lire('resultats'); $r[] = ['serveur' => $srv[$id]['nom'], 'cmd' => (string)($j['cmd'] ?? ''), 'ok' => (bool)($j['ok'] ?? false), 'texte' => mb_substr((string)($j['texte'] ?? ''), 0, 2000), 'heure' => date('c'), 'nonce' => $nonce];
    ecrire('resultats', array_slice($r, -100)); journal("résultat {$srv[$id]['nom']} " . ($j['cmd'] ?? ''));
    fin(200, ['ok' => true]);

case 'secret': // QR ou réglage à la main : donné une seule fois au téléphone, puis effacé (15 min max)
    telephone_obligatoire($tel, $a, $corps);
    $nonce = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($j['nonce'] ?? ''));
    $sec = array_filter(lire('secrets'), fn($x) => time() - (int)($x['t'] ?? 0) < 900);
    $res = null; foreach (lire('resultats') as $x) if ($nonce !== '' && ($x['nonce'] ?? '') === $nonce) $res = $x;
    if (!isset($sec[$nonce])) { ecrire('secrets', $sec); fin(200, ['pret' => $res !== null, 'ok' => $res['ok'] ?? null, 'texte' => $res['texte'] ?? '']); }
    $v = $sec[$nonce]['v']; unset($sec[$nonce]); ecrire('secrets', $sec);
    journal('secret remis au téléphone');
    fin(200, ['pret' => true, 'ok' => true, 'secret' => $v, 'texte' => $res['texte'] ?? '']);

case 'commande': // le téléphone envoie une commande signée ; le relais la vérifie, le gardien la revérifie
    telephone_obligatoire($tel, $a, $corps);
    $c = (string)($j['cmd'] ?? ''); $sid = (string)($j['serveur'] ?? ''); $ts = (int)($j['ts'] ?? 0);
    if (!in_array($c, SIMPLES, true) && !in_array($c, DANGEREUSES, true)) fin(400, ['erreur' => 'commande hors liste']);
    if (abs(time() - $ts) > FENETRE) fin(401, ['erreur' => 'commande trop vieille']);
    $donnee = implode('|', [$c, $sid, (string)($j['param'] ?? ''), $ts, (string)($j['nonce'] ?? '')]);
    $cle = in_array($c, DANGEREUSES, true) ? ($tel['commande'] ?? '') : ($tel['lecture'] ?? '');
    if (!verif($cle, $donnee, (string)($j['sig'] ?? ''))) fin(401, ['erreur' => in_array($c, DANGEREUSES, true) ? 'empreinte obligatoire' : 'signature refusée']);
    if (!isset(lire('serveurs')[$sid])) fin(404, ['erreur' => 'serveur inconnu']);
    $file = lire('file'); $file[$sid][] = $j; ecrire('file', $file);
    journal("commande $c → $sid");
    fin(200, ['ok' => true, 'info' => 'envoyée, le gardien l\'exécute dans la minute']);

case 'mail_regler': // 28/12 23h40 : adresse du mail d'alerte (rouge), réglée depuis l'appli signée
    telephone_obligatoire($tel, $a, $corps);
    $m = trim((string)($j['mail'] ?? '')); if (!filter_var($m, FILTER_VALIDATE_EMAIL)) fin(400, ['erreur' => 'adresse mail invalide']);
    ecrire('alerte', ['mail' => $m]); journal('mail d\'alerte réglé');
    $ok = @mail($m, 'HNODE GUARD : essai', "Ceci est le mail d'essai de HNODE GUARD. Les alertes rouges arriveront ici.", 'From: hnode-guard@' . (gethostname() ?: 'relais'));
    if (!$ok) fin(500, ['erreur' => "le serveur n'a pas pu envoyer le mail (programme d'envoi de mail absent ?)"]);
    fin(200, ['ok' => true]);

case 'console_regler': // adresse + clé de la porte en lecture seule de la console H-DRIVER (réglées depuis l'appli)
    telephone_obligatoire($tel, $a, $corps);
    $u = trim((string)($j['url'] ?? '')); $k = trim((string)($j['cle'] ?? ''));
    if (!preg_match('~^https://[a-z0-9.-]+(:[0-9]+)?/[^\s]*hnode\.php$~i', $u)) fin(400, ['erreur' => 'adresse invalide : elle doit commencer par https:// et finir par api/hnode.php']);
    if (!preg_match('/^[a-f0-9]{48}$/', $k)) fin(400, ['erreur' => 'clé invalide : copie-la dans la console, page Charge du serveur']);
    $r = console_lire($u, $k); if (isset($r['erreur'])) fin(400, ['erreur' => 'la console refuse : ' . $r['erreur']]);
    ecrire('console', ['url' => $u, 'cle' => $k]); @unlink(D . '/console_cache.json'); journal("console réglée $u");
    fin(200, ['ok' => true]);

case 'programmes': // état des programmes, chefs et garde-fous lu dans la console H-DRIVER (cache 30 s)
    telephone_obligatoire($tel, $a, $corps);
    $c = lire('console'); if (empty($c['url'])) fin(200, ['regle' => false]);
    $cache = lire('console_cache'); if (!empty($cache['t']) && time() - (int)$cache['t'] < 30) fin(200, ['regle' => true] + $cache['r']);
    $r = console_lire((string)$c['url'], (string)$c['cle']);
    if (isset($r['erreur'])) fin(200, ['regle' => true, 'erreur' => $r['erreur']]);
    ecrire('console_cache', ['t' => time(), 'r' => $r]);
    histo_ajouter('hist_console', [time(), (float)($r['lignes']['24h'] ?? 0), (float)($r['lignes']['erreur'] ?? 0), (float)($r['avance']['faites'] ?? 0), (float)($r['journal']['tecas#24h'] ?? 0)]);
    fin(200, ['regle' => true, 'courbes' => $courbes] + $r);

default:
    fin(404, ['erreur' => 'le relais ne connaît pas « ' . $a . ' » : mets-le à jour (ligne maj_relais.sh sur le 212)']);
}
