<?php
declare(strict_types=1);

require __DIR__ . '/config.php';
require __DIR__ . '/mailer.php';
require __DIR__ . '/sms.php';

/* ------------------------------------------------------------------ request guard, headers, session */
$remote = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
if (LOCALHOST_ONLY && !in_array($remote, ['127.0.0.1', '::1'], true)) {
    http_response_code(403);
    header('Content-Type: text/plain');
    exit('inSight only runs on localhost.');
}

/** True when the visitor reached us over HTTPS (also behind a proxy / load balancer that terminates TLS). */
function is_https(): bool
{
    if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') return true;
    return strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https';
}

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: same-origin');

session_name('insight_sid');
session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'httponly' => true, 'secure' => is_https(), 'samesite' => 'Lax']);
session_start();

/* ------------------------------------------------------------------ JSON helpers */
function out(array $data, int $code = 200): never
{
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

function fail(string $message, int $code = 400, array $extra = []): never
{
    out(['ok' => false, 'error' => $message] + $extra, $code);
}

function input(): array
{
    static $data = null;
    if ($data === null) {
        $raw = file_get_contents('php://input');
        $data = $raw ? (json_decode($raw, true) ?: []) : [];
        if (!is_array($data)) $data = [];
    }
    return $data;
}

function str(string $key, int $max = 255): string
{
    $v = input()[$key] ?? '';
    return is_string($v) ? mb_substr($v, 0, $max) : '';
}

/* ------------------------------------------------------------------ database (Supabase Postgres)
 * The tables are created once with supabase/schema.sql (Supabase -> SQL Editor). The app never changes the schema.
 */
function db(): PDO
{
    static $pdo = null;
    if ($pdo) return $pdo;

    $opts = [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
        PDO::PGSQL_ATTR_DISABLE_PREPARES => true,   // Supabase's pooler (pgbouncer, transaction mode) does not keep prepared statements
    ];

    try {
        if (defined('DB_DSN')) {                                   // used only by automated tests
            $pdo = new PDO(DB_DSN, defined('DB_DSN_USER') ? DB_DSN_USER : null, defined('DB_DSN_PASS') ? DB_DSN_PASS : null, $opts);
        } else {
            [$dsn, $user, $pass] = pg_dsn_from_url(DATABASE_URL);
            $pdo = new PDO($dsn, $user, $pass, $opts);
        }
        $pdo->exec("SET TIME ZONE 'UTC'");
    } catch (Throwable $e) {
        error_log('inSight DB connection failed: ' . $e->getMessage());
        fail('The database is not reachable right now. Please try again in a moment.', 503);
    }
    return $pdo;
}

/** "postgresql://user:pass@host:6543/postgres" -> [pdo dsn, user, password]. */
function pg_dsn_from_url(string $url): array
{
    $p = parse_url($url);
    if (!$p || empty($p['host']) || empty($p['user'])) throw new RuntimeException('DATABASE_URL is missing or not a valid postgresql:// URL');
    $db = isset($p['path']) ? ltrim($p['path'], '/') : 'postgres';
    $dsn = 'pgsql:host=' . $p['host'] . ';port=' . ($p['port'] ?? 5432) . ';dbname=' . ($db !== '' ? $db : 'postgres') . ';sslmode=' . (in_array($p['host'], ['localhost', '127.0.0.1'], true) ? 'prefer' : 'require');
    return [$dsn, rawurldecode($p['user']), rawurldecode($p['pass'] ?? '')];
}

/** Postgres "unique violation" (also accepts the old MySQL code 23000). */
function is_duplicate(PDOException $e): bool
{
    return in_array((string)$e->getCode(), ['23505', '23000'], true);
}

function now(): string { return gmdate('Y-m-d H:i:s'); }

/* ------------------------------------------------------------------ encryption of the authenticator secret */
function app_key(): string
{
    static $key = null;
    if ($key !== null) return $key;
    $b64 = APP_KEY;
    if ($b64 === '') {                                             // local development only: fall back to a key file
        $file = __DIR__ . '/secret.key';
        if (!is_file($file)) {
            if (getenv('APP_ENV') === 'production') fail('Server is not configured (APP_KEY is missing).', 500);
            file_put_contents($file, base64_encode(random_bytes(32)), LOCK_EX);
            @chmod($file, 0600);
        }
        $b64 = trim((string)file_get_contents($file));
    }
    $raw = base64_decode(trim($b64), true);
    if ($raw === false || strlen($raw) !== 32) {
        error_log('inSight: APP_KEY must be base64 of exactly 32 bytes');
        fail('Server is not configured correctly (encryption key).', 500);
    }
    return $key = $raw;
}

function enc_secret(string $plain): string
{
    $iv = random_bytes(12);
    $ct = openssl_encrypt($plain, 'aes-256-gcm', app_key(), OPENSSL_RAW_DATA, $iv, $tag);
    return base64_encode($iv . $tag . $ct);
}

function dec_secret(string $stored): ?string
{
    $raw = base64_decode($stored, true);
    if ($raw === false || strlen($raw) < 29) return null;
    $plain = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', app_key(), OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16));
    return $plain === false ? null : $plain;
}

/* ------------------------------------------------------------------ what is stored in MySQL: hashes and encrypted fields
 *  - passwords, security answers, recovery codes: one-way hashes (bcrypt over an HMAC with the key in api/secret.key,
 *    so a stolen database alone cannot be cracked offline).
 *  - email: a keyed hash (used to find the account) + an encrypted copy (needed to send mail).
 *  - name, phone: encrypted (the phone number is needed to send text messages, so it cannot be a one-way hash).
 *  - authenticator secret: encrypted (the server must read it to check codes).
 */
function derived_key(string $purpose): string { return hash_hmac('sha256', 'insight:' . $purpose, app_key(), true); }

function pw_hash(string $plain): string
{
    return 'p1$' . password_hash(base64_encode(hash_hmac('sha256', $plain, derived_key('pepper'), true)), PASSWORD_DEFAULT);
}

/** Checks a password / answer / code against a stored hash (also accepts hashes made before the key was added). */
function pw_verify(string $plain, string $stored): bool
{
    if (str_starts_with($stored, 'p1$')) {
        return password_verify(base64_encode(hash_hmac('sha256', $plain, derived_key('pepper'), true)), substr($stored, 3));
    }
    return password_verify($plain, $stored);
}

function pw_is_legacy(string $stored): bool { return !str_starts_with($stored, 'p1$'); }

function pii_enc(string $plain): string { return 'e1:' . enc_secret($plain); }

function pii_dec(string $stored): string
{
    if (!str_starts_with($stored, 'e1:')) return $stored;           // row not protected yet
    return dec_secret(substr($stored, 3)) ?? '';
}

function email_hash(string $email): string { return hash_hmac('sha256', norm_email($email), derived_key('email-index')); }
function phone_hash(string $phone): string { return hash_hmac('sha256', $phone, derived_key('phone-index')); }

/* ------------------------------------------------------------------ names, usernames, "already exists" checks */

/** Collapses spaces: "  juan   dela cruz " -> "juan dela cruz" (case is kept). */
function clean_name_part(string $s): string { return trim((string)preg_replace('/\s+/u', ' ', $s)); }

/** "First Middle Last" (middle is optional). This is what is shown in the app and stored (encrypted) in full_name. */
function compose_full_name(string $first, string $middle, string $last): string
{
    return trim($first . ($middle !== '' ? ' ' . $middle : '') . ' ' . $last);
}

/** Same person, same hash: lower case, one space between words, curly apostrophe -> straight. */
function name_hash(string $first, string $middle, string $last): string
{
    $n = mb_strtolower(str_replace('’', "'", clean_name_part(compose_full_name($first, $middle, $last))));
    return hash_hmac('sha256', $n, derived_key('name-index'));
}

/** Error text for one part of a name, or null when it is fine. Letters only: NO digits. */
function name_part_problem(string $v, string $label, bool $required): ?string
{
    if ($v === '') return $required ? 'Please enter your ' . mb_strtolower($label) . '.' : null;
    if (preg_match('/\d/u', $v)) return "$label can’t contain numbers.";
    if (!preg_match('/^\p{L}[\p{L}\s.\'’-]*$/u', $v)) return "$label can only contain letters (spaces, . ' and - are allowed).";
    if ($required && mb_strlen($v) < 2) return "$label needs at least 2 letters.";
    if (mb_strlen($v) > 60) return "$label is too long (60 characters max).";
    return null;
}

/** Reads and validates lastName / firstName / middleName (optional) from the JSON body. Returns [first, middle, last]. */
function read_name_parts(): array
{
    $last   = clean_name_part(str('lastName', 120));
    $first  = clean_name_part(str('firstName', 120));
    $middle = clean_name_part(str('middleName', 120));
    if ($p = name_part_problem($last,   'Last name',   true))  fail($p, 400, ['field' => 'lastName']);
    if ($p = name_part_problem($first,  'First name',  true))  fail($p, 400, ['field' => 'firstName']);
    if ($p = name_part_problem($middle, 'Middle name', false)) fail($p, 400, ['field' => 'middleName']);
    return [$first, $middle, $last];
}

function norm_username(string $u): string { return strtolower(trim($u)); }

function username_problem(string $u): ?string
{
    if ($u === '') return 'Please choose a username.';
    return preg_match('/^[a-z0-9._]{3,30}$/', $u) ? null : 'Username: 3 to 30 characters, using letters, numbers, dots and underscores.';
}

/**
 * Stops the request (409) when the username, phone number or full name already belongs to an account.
 * Looks in BOTH account tables. When editing a profile, pass the editor's own table + id so their own row is ignored.
 */
function ensure_identity_free(string $nameHash, string $phone, string $username, ?string $selfTable = null, int $selfId = 0): void
{
    $checks = [
        ['name_hash',  'fullName', $nameHash,         'An account with this full name already exists.'],
        ['phone_hash', 'phone',    phone_hash($phone), 'An account with this phone number already exists.'],
        ['username',   'username', $username,         'That username is already taken.'],
    ];
    foreach ($checks as [$col, $field, $val, $msg]) {
        if ($val === '') continue;
        foreach (['users', 'users_nomfa'] as $tbl) {
            $sql = "SELECT 1 FROM $tbl WHERE $col = ?";
            $args = [$val];
            if ($tbl === $selfTable) { $sql .= ' AND id <> ?'; $args[] = $selfId; }
            $st = db()->prepare($sql);
            $st->execute($args);
            if ($st->fetch()) fail($msg, 409, ['field' => $field]);
        }
    }
}

/** For the race where two people sign up at the same moment: the unique index in the database catches it. [message, field] */
function duplicate_info(PDOException $e): array
{
    $m = $e->getMessage();
    if (str_contains($m, 'username'))   return ['That username is already taken.', 'username'];
    if (str_contains($m, 'phone_hash')) return ['An account with this phone number already exists.', 'phone'];
    if (str_contains($m, 'name_hash'))  return ['An account with this full name already exists.', 'fullName'];
    return ['An account with this email already exists.', 'email'];
}

/** Turns a users / users_nomfa row from MySQL into one with readable full_name, email and phone. */
function pii_open(array $row): array
{
    if (isset($row['email_enc']) && $row['email_enc'] !== null && $row['email_enc'] !== '') $row['email'] = pii_dec((string)$row['email_enc']);
    if (isset($row['full_name'])) $row['full_name'] = pii_dec((string)$row['full_name']);
    foreach (['first_name', 'middle_name', 'last_name'] as $c) {
        if (isset($row[$c]) && $row[$c] !== '') $row[$c] = pii_dec((string)$row[$c]);
    }
    if (isset($row['phone']))     $row['phone']     = pii_dec((string)$row['phone']);
    return $row;
}

/** Only for the "no MFA" accounts: look one up by (normalised) email or phone. */
function nomfa_by(string $by, string $value): ?array
{
    $st = $by === 'email'
        ? db()->prepare('SELECT * FROM users_nomfa WHERE email = ?')
        : db()->prepare('SELECT * FROM users_nomfa WHERE phone_hash = ?');
    $st->execute([$by === 'email' ? email_hash($value) : phone_hash($value)]);
    $row = $st->fetch();
    return $row ? pii_open($row) : null;
}

/* ------------------------------------------------------------------ TOTP (RFC 6238: SHA-1, 6 digits, 30 s) */
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function b32_encode(string $bin): string
{
    $bits = '';
    foreach (str_split($bin) as $c) $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
    $out = '';
    foreach (str_split($bits, 5) as $chunk) $out .= B32[bindec(str_pad($chunk, 5, '0'))];
    return $out;
}

function b32_decode(string $s): string
{
    $bits = '';
    foreach (str_split(strtoupper(preg_replace('/[\s=-]/', '', $s))) as $c) {
        $i = strpos(B32, $c);
        if ($i === false) return '';
        $bits .= str_pad(decbin($i), 5, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 8) as $byte) {
        if (strlen($byte) === 8) $out .= chr(bindec($byte));
    }
    return $out;
}

function totp_new_secret(): string { return b32_encode(random_bytes(20)); }

function totp_at(string $secret, int $step): string
{
    $h = hash_hmac('sha1', pack('J', $step), b32_decode($secret), true);
    $o = ord($h[19]) & 15;
    $bin = ((ord($h[$o]) & 0x7f) << 24) | (ord($h[$o + 1]) << 16) | (ord($h[$o + 2]) << 8) | ord($h[$o + 3]);
    return str_pad((string)($bin % 1000000), 6, '0', STR_PAD_LEFT);
}

/** Accepts the previous, current and next 30-second step. Returns ['ok'=>bool,'step'=>?int,'reused'=>bool]. */
function totp_check(string $secret, string $code, int $lastStep, ?int $now = null): array
{
    $code = preg_replace('/\s/', '', $code);
    if (!preg_match('/^\d{6}$/', $code)) return ['ok' => false, 'step' => null, 'reused' => false];
    $cur = intdiv($now ?? time(), 30);
    for ($d = -1; $d <= 1; $d++) {
        $step = $cur + $d;
        if (hash_equals(totp_at($secret, $step), $code)) {
            return $step > $lastStep
                ? ['ok' => true, 'step' => $step, 'reused' => false]
                : ['ok' => false, 'step' => $step, 'reused' => true];
        }
    }
    return ['ok' => false, 'step' => null, 'reused' => false];
}

/* ------------------------------------------------------------------ attempt limits (stored in MySQL)
 * The first lock comes after $max wrong tries and lasts $lockSeconds (60 s for passwords and codes).
 * After that, ONE more wrong try locks again for twice as long: 60 s -> 120 s -> 240 s -> ... (capped at 1 hour).
 * A correct try clears everything; so does staying away for 1 minute after a lock ended.
 * The scope (which contains the email) is stored as a keyed hash, never as plain text.
 */
const LOCK_MAX_SECONDS = 3600;
const LOCK_FORGET_AFTER = 60;

function scope_key(string $scope): string { return hash_hmac('sha256', $scope, derived_key('lock-scope')); }

/** Seconds of the lock that lock_fail() just set (0 if it did not lock). */
function lock_last(?int $set = null): int
{
    static $v = 0;
    if ($set !== null) $v = $set;
    return $v;
}

function lock_left(string $scope): int
{
    $st = db()->prepare('SELECT locked_until FROM login_attempts WHERE scope = ?');
    $st->execute([scope_key($scope)]);
    $row = $st->fetch();
    return $row ? max(0, (int)$row['locked_until'] - time()) : 0;
}

/** Records a failed try. Returns the number of tries left (0 = now locked, see lock_last() for how long). */
function lock_fail(string $scope, int $max, int $lockSeconds, bool $escalate = true, int $forgetAfter = LOCK_FORGET_AFTER): int
{
    $key = scope_key($scope);
    $pdo = db();
    lock_last(0);
    $pdo->beginTransaction();
    try {
        $st = $pdo->prepare('SELECT fails, strikes, locked_until FROM login_attempts WHERE scope = ? FOR UPDATE');
        $st->execute([$key]);
        $row = $st->fetch();

        $fails = $row ? (int)$row['fails'] : 0;
        $strikes = $row ? (int)$row['strikes'] : 0;
        if ($row && $strikes > 0 && time() - (int)$row['locked_until'] > $forgetAfter) { $strikes = 0; $fails = 0; }

        $fails++;
        $threshold = ($escalate && $strikes > 0) ? 1 : $max;       // after a lock, the very next wrong try locks again
        $until = 0;
        if ($fails >= $threshold) {
            $seconds = $escalate ? min(LOCK_MAX_SECONDS, $lockSeconds * (2 ** $strikes)) : $lockSeconds;
            $until = time() + $seconds;
            $fails = 0;
            if ($escalate) $strikes++;
            lock_last($seconds);
        }
        $pdo->prepare('INSERT INTO login_attempts (scope, fails, strikes, locked_until) VALUES (?, ?, ?, ?)
                       ON CONFLICT (scope) DO UPDATE SET fails = EXCLUDED.fails, strikes = EXCLUDED.strikes, locked_until = EXCLUDED.locked_until')
            ->execute([$key, $fails, $strikes, $until]);
        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
    return $until ? 0 : $max - $fails;
}

function lock_clear(string $scope): void
{
    db()->prepare('DELETE FROM login_attempts WHERE scope = ?')->execute([scope_key($scope)]);
}

/** "Try again in 45s." / "Try again in 4 minutes." */
function lock_text(int $s): string
{
    return $s >= 120 ? 'Try again in ' . (int)ceil($s / 60) . ' minutes.' : 'Try again in ' . $s . 's.';
}

function guard_lock(string $scope): void
{
    $left = lock_left($scope);
    if ($left > 0) fail('Too many incorrect attempts. ' . lock_text($left), 429, ['locked' => $left]);
}

/** Use right after lock_fail() returned 0: stops with the "locked for N seconds" answer. */
function fail_locked(string $what = 'attempts'): never
{
    $s = lock_last();
    fail('Too many incorrect ' . $what . '. ' . lock_text($s), 429, ['attemptsLeft' => 0, 'locked' => $s]);
}

/* ------------------------------------------------------------------ validation shared with the pages */
function password_problem(string $v): string
{
    $missing = [];
    if (strlen($v) < 8) $missing[] = '8+ characters';
    if (!preg_match('/[a-z]/', $v)) $missing[] = 'a lowercase letter';
    if (!preg_match('/[A-Z]/', $v)) $missing[] = 'an uppercase letter';
    if (!preg_match('/\d/', $v)) $missing[] = 'a number';
    if (!preg_match('/[^A-Za-z0-9]/', $v)) $missing[] = 'a symbol';
    if (strlen($v) > 72) return 'Password can be at most 72 characters.';
    return $missing ? 'Password needs ' . implode(', ', $missing) . '.' : '';
}

function norm_email(string $e): string { return strtolower(trim($e)); }
function valid_email(string $e): bool { return (bool)preg_match('/^[^\s@]+@[^\s@]+\.[^\s@]+$/', $e) && strlen($e) <= 190; }
function norm_answer(string $a): string { return preg_replace('/\s+/', ' ', mb_strtolower(trim($a))); }

/** "+639171234567" from what the user typed, or null if it is not a PH mobile number. */
function norm_phone(string $p): ?string
{
    $d = preg_replace('/\D/', '', $p);
    if (str_starts_with($d, '63') && strlen($d) === 12) $d = substr($d, 2);
    if (str_starts_with($d, '0')) $d = substr($d, 1);
    return preg_match('/^9\d{9}$/', $d) ? '+63' . $d : null;
}

const QUESTIONS = [
    'What was the name of your first pet?',
    'What is your mother’s maiden name?',
    'What was the name of your elementary school?',
    'In what city did your parents meet?',
    'What was your childhood nickname?',
    'What was the name of your favorite high school teacher?',
    'What was the make and model of your first phone?',
    'What was the name of the street you grew up on?',
    'What was your dream job as a kid?',
    'What was the first movie you watched in a cinema?',
];

/* ------------------------------------------------------------------ session state */
const FLOW_TTL = 900;   // seconds a half-finished login / reset stays valid

function begin_flow(int $uid, string $flow, string $utype = 'mfa'): void
{
    unset($_SESSION['uid'], $_SESSION['utype'], $_SESSION['reset_ok'], $_SESSION['enroll_secret'], $_SESSION['reset_email'], $_SESSION['reset_sms'], $_SESSION['pk_chal'], $_SESSION['passkey_setup']);
    $_SESSION['pending'] = ['uid' => $uid, 'flow' => $flow, 'utype' => $utype, 'at' => time()];
}

function pending(?string $flow = null): array
{
    $p = $_SESSION['pending'] ?? null;
    if (!$p || time() - $p['at'] > FLOW_TTL || ($flow && $p['flow'] !== $flow)) {
        fail('Your session expired. Please start again.', 401, ['expired' => true]);
    }
    return $p;
}

function complete_login(int $uid, string $utype): void
{
    session_regenerate_id(true);
    $_SESSION = ['uid' => $uid, 'utype' => $utype];
}

function authorize_reset(int $uid, string $utype, string $method): void
{
    unset($_SESSION['pending'], $_SESSION['enroll_secret'], $_SESSION['pk_chal']);
    $_SESSION['reset_ok'] = ['uid' => $uid, 'utype' => $utype, 'method' => $method, 'at' => time()];
}

function user_by_email(string $email): ?array
{
    $st = db()->prepare('SELECT * FROM users WHERE email = ?');
    $st->execute([email_hash($email)]);
    $row = $st->fetch();
    return $row ? pii_open($row) : null;
}

/**
 * Finds an account for the login box: the person may type an email, a PH phone number or a username.
 * $table is 'users' or 'users_nomfa'. Returns the row (readable fields) or null.
 */
function login_lookup(string $table, string $raw): ?array
{
    $raw = trim($raw);
    if ($raw === '') return null;
    $tries = [];
    if (str_contains($raw, '@')) {
        $tries[] = ['email', email_hash(norm_email($raw))];
    } else {
        if ($ph = norm_phone($raw)) $tries[] = ['phone_hash', phone_hash($ph)];
        $tries[] = ['username', norm_username($raw)];          // also tried when it looks like a number: usernames may be digits
    }
    foreach ($tries as [$col, $val]) {
        $st = db()->prepare("SELECT * FROM $table WHERE $col = ?");
        $st->execute([$val]);
        if ($row = $st->fetch()) return pii_open($row);
    }
    return null;
}

function user_by_id(int $id): ?array
{
    $st = db()->prepare('SELECT * FROM users WHERE id = ?');
    $st->execute([$id]);
    $row = $st->fetch();
    return $row ? pii_open($row) : null;
}

function otpauth_uri(string $email, string $secret): string
{
    return 'otpauth://totp/' . rawurlencode(TOTP_ISSUER) . ':' . rawurlencode($email) .
        '?secret=' . $secret . '&issuer=' . rawurlencode(TOTP_ISSUER) . '&algorithm=SHA1&digits=6&period=30';
}

/** Email a fresh 6-digit reset code to the account and remember its hash in the session (reset flow, accounts with MFA). */
function send_reset_email_code(array $u, string $purpose = 'reset'): void
{
    if (!mail_enabled()) fail('Email codes are not set up on this server yet. Please choose another method.', 400);
    $prev = $_SESSION['reset_email'] ?? null;
    if ($prev && (int)$prev['uid'] === (int)$u['id'] && time() - $prev['sent'] < 30) {
        fail('Please wait ' . (30 - (time() - $prev['sent'])) . ' seconds before asking for another code.', 429, ['wait' => 30 - (time() - $prev['sent'])]);
    }
    $code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    if (!send_otp_email($u['email'], $code, $purpose, $u['full_name'] ?? null)) {
        fail('We could not send the email right now. Please try again in a moment.', 502);
    }
    $_SESSION['reset_email'] = ['uid' => (int)$u['id'], 'hash' => password_hash($code, PASSWORD_DEFAULT), 'exp' => time() + OTP_TTL_MIN * 60, 'sent' => time()];
}

function mask_email(string $e): string { return $e[0] . '***' . substr($e, strpos($e, '@')); }

/** Text a fresh 6-digit reset code to the account's mobile number (reset flow, accounts with MFA). */
function send_reset_sms_code(array $u, string $purpose = 'reset'): void
{
    if (!sms_enabled()) fail('Text message codes are not set up on this server yet. Please choose another method.', 400);
    $prev = $_SESSION['reset_sms'] ?? null;
    if ($prev && (int)$prev['uid'] === (int)$u['id'] && time() - $prev['sent'] < 30) {
        fail('Please wait ' . (30 - (time() - $prev['sent'])) . ' seconds before asking for another code.', 429, ['wait' => 30 - (time() - $prev['sent'])]);
    }
    // Hourly cap per account, kept in the database so clearing cookies does not get around it (texts can cost money).
    $scope = 'smssend:mfa:' . (int)$u['id'];
    $wait = lock_left($scope);
    if ($wait > 0) fail('Too many codes were requested. ' . lock_text($wait), 429, ['locked' => $wait]);
    lock_fail($scope, (int)SMS_MAX_PER_HOUR, 60);
    $code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    if (!send_otp_sms($u['phone'], $code, $purpose)) {
        fail('We could not send the text message right now. Please try again in a moment.', 502);
    }
    $_SESSION['reset_sms'] = ['uid' => (int)$u['id'], 'hash' => password_hash($code, PASSWORD_DEFAULT), 'exp' => time() + OTP_TTL_MIN * 60, 'sent' => time()];
}

function mask_phone(string $p): string { return substr($p, 0, 3) . ' *** **' . substr($p, -2); }

require __DIR__ . '/webauthn.php';
