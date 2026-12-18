<?php
/* API Prospection terrain — PHP 8 + MySQL (hébergement OVH)
   Un seul fichier. Réglages de connexion dans config.php (non versionné). */
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');
header('Referrer-Policy: same-origin');

function out($d, int $code = 200): void { http_response_code($code); echo json_encode($d, JSON_UNESCAPED_UNICODE); exit; }
function fail(string $m, int $code = 400): void { out(['error' => $m], $code); }
function now_ms(): int { return (int) floor(microtime(true) * 1000); }
function okid($id): bool { return is_string($id) && preg_match('~^[A-Za-z0-9_:/.\-]{1,80}$~', $id) === 1; }

if (!is_file(__DIR__ . '/config.php')) fail('Fichier api/config.php manquant : copiez config.sample.php en config.php et remplissez-le.', 500);
require __DIR__ . '/config.php';

$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
// sessions dans un dossier propre au CRM (18/12/2026) : le dossier commun des sessions de l'hébergement OVH
// est vidé au bout d'environ 24 min → déconnexions ; ici les sessions vivent 30 jours
$dirSess = __DIR__ . '/sessions';
if (!is_dir($dirSess)) { @mkdir($dirSess, 0700, true); @file_put_contents($dirSess . '/.htaccess', "Require all denied\n"); }
if (is_dir($dirSess) && is_writable($dirSess)) session_save_path($dirSess);
session_name('CRMSESS');
session_set_cookie_params(['lifetime' => 60 * 60 * 24 * 30, 'path' => '/', 'secure' => $https, 'httponly' => true, 'samesite' => 'Strict']);
ini_set('session.gc_maxlifetime', (string) (60 * 60 * 24 * 30));
session_start();

try {
    $pdo = new PDO('mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4', DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::ATTR_EMULATE_PREPARES => false,
    ]);
} catch (Throwable $e) {
    fail('Connexion à la base impossible : vérifiez les réglages de api/config.php.', 500);
}

function q(string $sql, array $p = []): PDOStatement { global $pdo; $s = $pdo->prepare($sql); $s->execute($p); return $s; }

function ensure_schema(): void {
    global $pdo;
    $pdo->exec("CREATE TABLE IF NOT EXISTS crm_users (id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(120) NOT NULL UNIQUE, email VARCHAR(190) NOT NULL UNIQUE,
        pass VARCHAR(255) NOT NULL, role VARCHAR(10) NOT NULL DEFAULT 'rep', dep VARCHAR(500) NOT NULL DEFAULT '', cp VARCHAR(2000) NOT NULL DEFAULT '',
        tel VARCHAR(40) NOT NULL DEFAULT '', active TINYINT NOT NULL DEFAULT 1, updated BIGINT NOT NULL DEFAULT 0) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    $pdo->exec("CREATE TABLE IF NOT EXISTS crm_accounts (id VARCHAR(80) PRIMARY KEY, rep VARCHAR(120) NOT NULL DEFAULT '', data LONGTEXT NOT NULL,
        updated BIGINT NOT NULL, INDEX(rep), INDEX(updated)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    $pdo->exec("CREATE TABLE IF NOT EXISTS crm_visits (id VARCHAR(80) PRIMARY KEY, account_id VARCHAR(80) NOT NULL, rep VARCHAR(120) NOT NULL DEFAULT '',
        data LONGTEXT NOT NULL, updated BIGINT NOT NULL, INDEX(account_id), INDEX(rep), INDEX(updated)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    $pdo->exec("CREATE TABLE IF NOT EXISTS crm_settings (k VARCHAR(40) PRIMARY KEY, v LONGTEXT NOT NULL, updated BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    $pdo->exec("CREATE TABLE IF NOT EXISTS crm_deleted (kind CHAR(1) NOT NULL, id VARCHAR(80) NOT NULL, updated BIGINT NOT NULL, PRIMARY KEY(kind, id), INDEX(updated)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    $pdo->exec("CREATE TABLE IF NOT EXISTS crm_attempts (ip VARCHAR(64) NOT NULL, t INT NOT NULL, INDEX(ip, t)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
}

const SET_KEYS = ['profiles', 'excl', 'exclSiren', 'brands', 'hide', 'lists'];

function me(): ?array {
    if (empty($_SESSION['uid'])) return null;
    $u = q('SELECT * FROM crm_users WHERE id=? AND active=1', [$_SESSION['uid']])->fetch();
    return $u ?: null;
}
function pub_user(array $u, bool $admin): array {
    $r = ['id' => (int) $u['id'], 'name' => $u['name'], 'role' => $u['role'], 'dep' => $u['dep'], 'cp' => $u['cp'], 'tel' => $u['tel'], 'active' => (int) $u['active']];
    $r['email'] = $u['email'];
    return $r;
}
function body(): array {
    $raw = file_get_contents('php://input') ?: '';
    if (strlen($raw) > 8 * 1024 * 1024) fail('Envoi trop volumineux', 413);
    $j = json_decode($raw, true);
    return is_array($j) ? $j : [];
}
function need_post(): void {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') fail('Méthode non autorisée', 405);
    if (($_SERVER['HTTP_X_CRM'] ?? '') !== '1') fail('Requête refusée', 403);
}
function ip(): string { return substr((string) ($_SERVER['REMOTE_ADDR'] ?? ''), 0, 64); }
function check_pass(string $p): void { if (mb_strlen($p) < 10) fail('Le mot de passe doit faire au moins 10 caractères.'); }
function clean_list(string $s, int $max): string { return mb_substr(trim(preg_replace('~\s+~u', ' ', $s)), 0, $max); }

function data_for(array $me, int $since = -1): array {
    $admin = $me['role'] === 'admin';
    $w = $since >= 0 ? ' AND updated > ' . (int) $since : '';
    if ($admin) {
        $acc = q('SELECT data FROM crm_accounts WHERE 1' . $w)->fetchAll(PDO::FETCH_COLUMN);
        $vis = q('SELECT data FROM crm_visits WHERE 1' . $w)->fetchAll(PDO::FETCH_COLUMN);
    } else {
        $acc = q('SELECT data FROM crm_accounts WHERE rep=?' . $w, [$me['name']])->fetchAll(PDO::FETCH_COLUMN);
        $vis = q('SELECT data FROM crm_visits WHERE (rep=? OR account_id IN (SELECT id FROM crm_accounts WHERE rep=?))' . $w, [$me['name'], $me['name']])->fetchAll(PDO::FETCH_COLUMN);
    }
    $set = [];
    foreach (q('SELECT k, v FROM crm_settings WHERE 1' . $w)->fetchAll() as $r) $set[$r['k']] = json_decode($r['v'], true);
    $users = array_map(fn($u) => pub_user($u, $admin), q('SELECT * FROM crm_users ORDER BY name')->fetchAll());
    return [
        'accounts' => array_values(array_filter(array_map(fn($s) => json_decode($s, true), $acc))),
        'visits' => array_values(array_filter(array_map(fn($s) => json_decode($s, true), $vis))),
        'settings' => (object) $set,
        'users' => $users,
    ];
}

$a = (string) ($_GET['a'] ?? '');

if ($a === 'status') {
    ensure_schema();
    $n = (int) q('SELECT COUNT(*) FROM crm_users')->fetchColumn();
    $u = me();
    out(['setup' => $n === 0, 'user' => $u ? pub_user($u, $u['role'] === 'admin') : null]);
}

if ($a === 'setup') {
    need_post(); ensure_schema();
    if ((int) q('SELECT COUNT(*) FROM crm_users')->fetchColumn() > 0) fail('Le compte administrateur existe déjà.', 403);
    $b = body();
    $name = clean_list((string) ($b['name'] ?? ''), 120); $email = strtolower(trim((string) ($b['email'] ?? ''))); $pw = (string) ($b['password'] ?? '');
    if ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) fail('Nom et e-mail valides obligatoires.');
    check_pass($pw);
    q('INSERT INTO crm_users (name, email, pass, role, updated) VALUES (?,?,?,?,?)', [$name, $email, password_hash($pw, PASSWORD_DEFAULT), 'admin', now_ms()]);
    session_regenerate_id(true); $_SESSION['uid'] = (int) $GLOBALS['pdo']->lastInsertId();
    out(['ok' => true]);
}

if ($a === 'login') {
    need_post(); ensure_schema();
    $ip = ip(); q('DELETE FROM crm_attempts WHERE t < ?', [time() - 900]);
    if ((int) q('SELECT COUNT(*) FROM crm_attempts WHERE ip=?', [$ip])->fetchColumn() >= 10) fail('Trop d\'essais. Réessayez dans 15 minutes.', 429);
    $b = body(); $email = strtolower(trim((string) ($b['email'] ?? ''))); $pw = (string) ($b['password'] ?? '');
    $u = q('SELECT * FROM crm_users WHERE email=? AND active=1', [$email])->fetch();
    if (!$u || !password_verify($pw, $u['pass'])) { q('INSERT INTO crm_attempts (ip, t) VALUES (?,?)', [$ip, time()]); usleep(400000); fail('E-mail ou mot de passe incorrect.', 401); }
    if (password_needs_rehash($u['pass'], PASSWORD_DEFAULT)) q('UPDATE crm_users SET pass=? WHERE id=?', [password_hash($pw, PASSWORD_DEFAULT), $u['id']]);
    session_regenerate_id(true); $_SESSION['uid'] = (int) $u['id'];
    out(['ok' => true]);
}

if ($a === 'logout') { need_post(); $_SESSION = []; session_destroy(); out(['ok' => true]); }

$me = me();
if (!$me) fail('Session expirée : reconnectez-vous.', 401);
$admin = $me['role'] === 'admin';

if ($a === 'boot') {
    $ts = now_ms();
    out(['me' => pub_user($me, $admin), 'ts' => $ts] + data_for($me));
}

if ($a === 'changes') {
    $since = max(0, (int) ($_GET['since'] ?? 0)); $ts = now_ms();
    $d = data_for($me, $since);
    $del = q('SELECT kind, id FROM crm_deleted WHERE updated > ?', [$since])->fetchAll();
    out(['ts' => $ts, 'me' => pub_user($me, $admin), 'deleted' => $del] + $d);
}

if ($a === 'sync') {
    need_post(); $b = body(); $t = now_ms(); $n = ['accounts' => 0, 'visits' => 0, 'refused' => 0];
    $pdo->beginTransaction();
    try {
        foreach (($b['accounts'] ?? []) as $acc) {
            if (!is_array($acc) || !okid($acc['id'] ?? null)) { $n['refused']++; continue; }
            $ex = q('SELECT rep FROM crm_accounts WHERE id=?', [$acc['id']])->fetch();
            if (!$admin) { if ($ex && $ex['rep'] !== $me['name']) { $n['refused']++; continue; } $acc['rep'] = $me['name']; }
            $rep = mb_substr((string) ($acc['rep'] ?? ''), 0, 120);
            $js = json_encode($acc, JSON_UNESCAPED_UNICODE);
            if ($js === false || strlen($js) > 300000) { $n['refused']++; continue; }
            if ($ex && $ex['rep'] !== $rep) q('REPLACE INTO crm_deleted (kind, id, updated) VALUES (?,?,?)', ['a', $acc['id'], $t]);
            q('INSERT INTO crm_accounts (id, rep, data, updated) VALUES (?,?,?,?) ON DUPLICATE KEY UPDATE rep=VALUES(rep), data=VALUES(data), updated=VALUES(updated)', [$acc['id'], $rep, $js, $t + 1]);
            $n['accounts']++;
        }
        foreach (($b['visits'] ?? []) as $v) {
            if (!is_array($v) || !okid($v['id'] ?? null) || !okid($v['accountId'] ?? null)) { $n['refused']++; continue; }
            $ex = q('SELECT rep FROM crm_visits WHERE id=?', [$v['id']])->fetch();
            if (!$admin) {
                $own = q('SELECT 1 FROM crm_accounts WHERE id=? AND rep=?', [$v['accountId'], $me['name']])->fetchColumn();
                if (!$own || ($ex && $ex['rep'] !== $me['name'])) { $n['refused']++; continue; }
                $v['rep'] = $me['name'];
            }
            $js = json_encode($v, JSON_UNESCAPED_UNICODE);
            if ($js === false || strlen($js) > 300000) { $n['refused']++; continue; }
            q('INSERT INTO crm_visits (id, account_id, rep, data, updated) VALUES (?,?,?,?,?) ON DUPLICATE KEY UPDATE account_id=VALUES(account_id), rep=VALUES(rep), data=VALUES(data), updated=VALUES(updated)',
              [$v['id'], $v['accountId'], mb_substr((string) ($v['rep'] ?? ''), 0, 120), $js, $t + 1]);
            $n['visits']++;
        }
        foreach (($b['delVisits'] ?? []) as $id) {
            if (!okid($id)) continue;
            $ex = q('SELECT rep FROM crm_visits WHERE id=?', [$id])->fetch();
            if (!$ex || (!$admin && $ex['rep'] !== $me['name'])) continue;
            q('DELETE FROM crm_visits WHERE id=?', [$id]); q('REPLACE INTO crm_deleted (kind, id, updated) VALUES (?,?,?)', ['v', $id, $t + 1]);
        }
        if ($admin) foreach (($b['delAccounts'] ?? []) as $id) {
            if (!okid($id)) continue;
            foreach (q('SELECT id FROM crm_visits WHERE account_id=?', [$id])->fetchAll(PDO::FETCH_COLUMN) as $vid) q('REPLACE INTO crm_deleted (kind, id, updated) VALUES (?,?,?)', ['v', $vid, $t + 1]);
            q('DELETE FROM crm_visits WHERE account_id=?', [$id]); q('DELETE FROM crm_accounts WHERE id=?', [$id]);
            q('REPLACE INTO crm_deleted (kind, id, updated) VALUES (?,?,?)', ['a', $id, $t + 1]);
        }
        $set = is_array($b['settings'] ?? null) ? $b['settings'] : [];
        foreach ($set as $k => $v) {
            if (!in_array($k, SET_KEYS, true)) continue;
            if (!$admin) {
                if ($k !== 'hide' || !is_array($v)) continue;
                $cur = json_decode((string) (q('SELECT v FROM crm_settings WHERE k=?', ['hide'])->fetchColumn() ?: '[]'), true) ?: [];
                $have = array_column($cur, 'siret');
                foreach ($v as $h) if (is_array($h) && isset($h['siret']) && !in_array($h['siret'], $have, true)) { $cur[] = $h; $have[] = $h['siret']; }
                $v = $cur;
            }
            $js = json_encode($v, JSON_UNESCAPED_UNICODE);
            if ($js === false || strlen($js) > 2000000) continue;
            q('INSERT INTO crm_settings (k, v, updated) VALUES (?,?,?) ON DUPLICATE KEY UPDATE v=VALUES(v), updated=VALUES(updated)', [$k, $js, $t + 1]);
        }
        $pdo->commit();
    } catch (Throwable $e) { $pdo->rollBack(); fail('Enregistrement impossible sur le serveur.', 500); }
    out(['ok' => true] + $n);
}

if ($a === 'password') {
    need_post(); $b = body();
    if (!password_verify((string) ($b['old'] ?? ''), $me['pass'])) fail('Mot de passe actuel incorrect.', 403);
    check_pass((string) ($b['new'] ?? ''));
    q('UPDATE crm_users SET pass=? WHERE id=?', [password_hash((string) $b['new'], PASSWORD_DEFAULT), $me['id']]);
    out(['ok' => true]);
}

/* ----- administration des utilisateurs ----- */
if ($a === 'user_save') {
    need_post(); if (!$admin) fail('Réservé à l\'administrateur.', 403);
    $b = body(); $id = (int) ($b['id'] ?? 0);
    $name = clean_list((string) ($b['name'] ?? ''), 120); $email = strtolower(trim((string) ($b['email'] ?? '')));
    $role = ($b['role'] ?? 'rep') === 'admin' ? 'admin' : 'rep';
    $dep = clean_list((string) ($b['dep'] ?? ''), 500); $cp = clean_list((string) ($b['cp'] ?? ''), 2000); $tel = clean_list((string) ($b['tel'] ?? ''), 40);
    $active = !empty($b['active']) ? 1 : 0; $pw = (string) ($b['password'] ?? '');
    if ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) fail('Nom et e-mail valides obligatoires.');
    $dup = q('SELECT id FROM crm_users WHERE (name=? OR email=?) AND id<>?', [$name, $email, $id])->fetch();
    if ($dup) fail('Ce nom ou cet e-mail est déjà utilisé.');
    $t = now_ms();
    if ($id === 0) {
        check_pass($pw);
        q('INSERT INTO crm_users (name, email, pass, role, dep, cp, tel, active, updated) VALUES (?,?,?,?,?,?,?,?,?)', [$name, $email, password_hash($pw, PASSWORD_DEFAULT), $role, $dep, $cp, $tel, 1, $t]);
        out(['ok' => true, 'id' => (int) $pdo->lastInsertId()]);
    }
    $old = q('SELECT * FROM crm_users WHERE id=?', [$id])->fetch();
    if (!$old) fail('Utilisateur introuvable.', 404);
    if ($old['role'] === 'admin' && ($role !== 'admin' || !$active) && (int) q("SELECT COUNT(*) FROM crm_users WHERE role='admin' AND active=1")->fetchColumn() < 2) fail('Il faut garder au moins un administrateur actif.');
    $pdo->beginTransaction();
    q('UPDATE crm_users SET name=?, email=?, role=?, dep=?, cp=?, tel=?, active=?, updated=? WHERE id=?', [$name, $email, $role, $dep, $cp, $tel, $active, $t, $id]);
    if ($pw !== '') { check_pass($pw); q('UPDATE crm_users SET pass=? WHERE id=?', [password_hash($pw, PASSWORD_DEFAULT), $id]); }
    if ($old['name'] !== $name) {
        foreach (['crm_accounts', 'crm_visits'] as $tb) {
            foreach (q("SELECT id, data FROM $tb WHERE rep=?", [$old['name']])->fetchAll() as $r) {
                $d = json_decode($r['data'], true) ?: []; $d['rep'] = $name;
                q("UPDATE $tb SET rep=?, data=?, updated=? WHERE id=?", [$name, json_encode($d, JSON_UNESCAPED_UNICODE), $t + 1, $r['id']]);
            }
        }
    }
    $pdo->commit();
    out(['ok' => true, 'id' => $id]);
}

fail('Action inconnue', 404);
