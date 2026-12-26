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
const SIMPLES = ['etat_complet','maj_securite','vider_tmp','vider_cache_site','maintenance_site','renouveler_https','scan_antivirus','audit_anssi','scan_ports','debloquer_ip','vpn_etat','vpn_tester','vpn_relancer','relancer_copie','lancer_sauvegarde','tester_restauration'];
const DANGEREUSES = ['redemarrer_service','redemarrer_serveur','eteindre_serveur','restaurer_site_hier','bloquer_ip','bloquer_pays','couper_sessions_admin','changer_cles','vpn_ajouter','vpn_retirer','vpn_changer_cles','basculer_jumeau','revenir_principal','confinement'];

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
    foreach ($srv as $id => $s) { unset($s['jeton']); $s['id'] = $id; $s['en_ligne'] = (time() - (int)($s['vu'] ?? 0)) < 180; $out[] = $s; }
    fin(200, ['serveurs' => $out, 'resultats' => array_slice(lire('resultats'), -20), 'heure' => time()]);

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
    $srv[$id]['vu'] = time(); ecrire('serveurs', $srv);
    $file = lire('file'); $mes = $file[$id] ?? []; unset($file[$id]); ecrire('file', $file);
    fin(200, ['commandes' => $mes, 'cle_lecture' => $tel['lecture'] ?? '', 'cle_commande' => $tel['commande'] ?? '']);

case 'resultat':
    [$srv, $id] = gardien_obligatoire($j);
    $r = lire('resultats'); $r[] = ['serveur' => $srv[$id]['nom'], 'cmd' => (string)($j['cmd'] ?? ''), 'ok' => (bool)($j['ok'] ?? false), 'texte' => mb_substr((string)($j['texte'] ?? ''), 0, 2000), 'heure' => date('c')];
    ecrire('resultats', array_slice($r, -100)); journal("résultat {$srv[$id]['nom']} " . ($j['cmd'] ?? ''));
    fin(200, ['ok' => true]);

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

default:
    fin(404, ['erreur' => 'inconnu']);
}
