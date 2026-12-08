<?php
declare(strict_types=1);

/*
 * inSight - passkeys (WebAuthn) without any extra libraries.
 *   - Registration uses attestation "none" (the normal setting for passkeys).
 *   - Supported key types: ES256 (-7) and RS256 (-257), which covers Windows Hello, Android,
 *     iCloud Keychain, Google Password Manager, 1Password and most security keys.
 *   - User verification (fingerprint / face / PIN) is required both when adding and when using a passkey.
 * Loaded at the end of lib.php, so every helper from lib.php (fail(), str(), db(), ...) is available.
 */

defined('WEBAUTHN_RP_NAME')  or define('WEBAUTHN_RP_NAME', 'inSight');
defined('WEBAUTHN_RP_ID')    or define('WEBAUTHN_RP_ID', '');       // '' = use the host name of the page (e.g. localhost)
defined('WEBAUTHN_ORIGIN')   or define('WEBAUTHN_ORIGIN', '');      // '' = http(s)://host[:port] of the page
const PK_CHALLENGE_TTL = 300;   // seconds the browser has to answer a passkey prompt
const PK_MAX_PER_USER  = 10;

/* ------------------------------------------------------------------ base64url */
function b64u_enc(string $bin): string
{
    return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
}

function b64u_dec(string $s): ?string
{
    if ($s === '' || !preg_match('/^[A-Za-z0-9_-]+$/', $s)) return null;
    $r = base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
    return $r === false ? null : $r;
}

/* ------------------------------------------------------------------ tiny CBOR reader (definite lengths only) */
function cbor_decode(string $data, int &$pos = 0, int $depth = 0): mixed
{
    $size = strlen($data);
    if ($depth > 16 || $pos >= $size) throw new RuntimeException('bad cbor');
    $ib = ord($data[$pos++]);
    $major = $ib >> 5;
    $info = $ib & 31;

    if ($info < 24) {
        $len = $info;
    } elseif ($info >= 24 && $info <= 27) {
        $n = 1 << ($info - 24);                       // 1, 2, 4 or 8 bytes
        if ($pos + $n > $size) throw new RuntimeException('bad cbor');
        $raw = substr($data, $pos, $n);
        $pos += $n;
        $len = match ($n) { 1 => ord($raw), 2 => unpack('n', $raw)[1], 4 => unpack('N', $raw)[1], 8 => unpack('J', $raw)[1] };
        if ($len < 0) throw new RuntimeException('bad cbor');
    } else {
        throw new RuntimeException('unsupported cbor');   // indefinite length / reserved
    }

    switch ($major) {
        case 0: return $len;
        case 1: return -1 - $len;
        case 2:
        case 3:
            if ($pos + $len > $size) throw new RuntimeException('bad cbor');
            $s = substr($data, $pos, $len);
            $pos += $len;
            return $s;
        case 4:
            if ($len > $size - $pos) throw new RuntimeException('bad cbor');
            $arr = [];
            for ($i = 0; $i < $len; $i++) $arr[] = cbor_decode($data, $pos, $depth + 1);
            return $arr;
        case 5:
            if ($len > $size - $pos) throw new RuntimeException('bad cbor');
            $map = [];
            for ($i = 0; $i < $len; $i++) {
                $k = cbor_decode($data, $pos, $depth + 1);
                if (!is_int($k) && !is_string($k)) throw new RuntimeException('bad cbor key');
                $map[$k] = cbor_decode($data, $pos, $depth + 1);
            }
            return $map;
        case 7:
            if ($info === 20) return false;
            if ($info === 21) return true;
            if ($info === 22) return null;
            throw new RuntimeException('unsupported cbor');
        default:
            throw new RuntimeException('unsupported cbor');
    }
}

/* ------------------------------------------------------------------ authenticator data */
function pk_parse_auth_data(string $ad): array
{
    if (strlen($ad) < 37) throw new RuntimeException('authData too short');
    $r = [
        'rpIdHash'  => substr($ad, 0, 32),
        'flags'     => ord($ad[32]),
        'signCount' => unpack('N', substr($ad, 33, 4))[1],
        'cred'      => null,
    ];
    if ($r['flags'] & 0x40) {                         // attested credential data present
        if (strlen($ad) < 55) throw new RuntimeException('authData too short');
        $idLen = unpack('n', substr($ad, 53, 2))[1];
        if ($idLen < 1 || $idLen > 1023 || strlen($ad) < 55 + $idLen) throw new RuntimeException('bad credential id');
        $pos = 55 + $idLen;
        $r['cred'] = ['id' => substr($ad, 55, $idLen), 'key' => cbor_decode($ad, $pos)];
    }
    return $r;
}

/* ------------------------------------------------------------------ COSE key -> PEM (for openssl_verify) */
function der_len(int $n): string
{
    if ($n < 128) return chr($n);
    $b = ltrim(pack('N', $n), "\0");
    return chr(0x80 | strlen($b)) . $b;
}

function der_tlv(int $tag, string $value): string
{
    return chr($tag) . der_len(strlen($value)) . $value;
}

function der_uint(string $bin): string
{
    $bin = ltrim($bin, "\0");
    if ($bin === '') $bin = "\0";
    if (ord($bin[0]) & 0x80) $bin = "\0" . $bin;
    return der_tlv(0x02, $bin);
}

function pem_public(string $spkiDer): string
{
    return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spkiDer), 64, "\n") . "-----END PUBLIC KEY-----\n";
}

/** Returns ['pem' => string, 'alg' => int] or null when the key type is not supported / malformed. */
function pk_cose_to_pem(mixed $k): ?array
{
    if (!is_array($k)) return null;
    $kty = $k[1] ?? null;
    $alg = $k[3] ?? null;

    if ($kty === 2 && $alg === -7 && ($k[-1] ?? null) === 1) {            // EC2, ES256, curve P-256
        $x = $k[-2] ?? null;
        $y = $k[-3] ?? null;
        if (!is_string($x) || !is_string($y) || strlen($x) !== 32 || strlen($y) !== 32) return null;
        $spki = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . "\x04" . $x . $y;
        return ['pem' => pem_public($spki), 'alg' => -7];
    }

    if ($kty === 3 && $alg === -257) {                                    // RSA, RS256
        $n = $k[-1] ?? null;
        $e = $k[-2] ?? null;
        if (!is_string($n) || !is_string($e) || strlen($n) < 128 || strlen($e) < 1 || strlen($e) > 8) return null;
        $rsaKey = der_tlv(0x30, der_uint($n) . der_uint($e));
        $spki = der_tlv(0x30, hex2bin('300d06092a864886f70d0101010500') . der_tlv(0x03, "\0" . $rsaKey));
        return ['pem' => pem_public($spki), 'alg' => -257];
    }

    return null;
}

/* ------------------------------------------------------------------ site identity (rpId + origin) */
function wa_context(): array
{
    $hostHeader = strtolower((string)($_SERVER['HTTP_HOST'] ?? 'localhost'));
    $host = preg_replace('/:\d+$/', '', $hostHeader);
    if (WEBAUTHN_RP_ID === '' && (str_contains($host, ':') || str_contains($host, '[') || preg_match('/^\d+\.\d+\.\d+\.\d+$/', $host))) {
        // Browsers refuse passkeys for a bare IP address.
        fail('Passkeys need a domain name (for example http://localhost/ or https://your-site.com), not an IP address. Please open the site that way and try again.', 400, ['badHost' => true]);
    }
    $https = is_https();
    return [
        'rpId'   => WEBAUTHN_RP_ID !== '' ? WEBAUTHN_RP_ID : $host,
        'origin' => WEBAUTHN_ORIGIN !== '' ? WEBAUTHN_ORIGIN : ($https ? 'https' : 'http') . '://' . $hostHeader,
    ];
}

/* ------------------------------------------------------------------ challenges (single use, kept in the session) */
function pk_new_challenge(string $type, int $uid): string
{
    $c = b64u_enc(random_bytes(32));
    $_SESSION['pk_chal'] = ['v' => $c, 'type' => $type, 'uid' => $uid, 'at' => time()];
    return $c;
}

function pk_take_challenge(string $type, int $uid): ?string
{
    $c = $_SESSION['pk_chal'] ?? null;
    unset($_SESSION['pk_chal']);
    if (!$c || $c['type'] !== $type || (int)$c['uid'] !== $uid || time() - (int)$c['at'] > PK_CHALLENGE_TTL) return null;
    return (string)$c['v'];
}

/** Stable, non-guessable id the passkey is stored under on the device (not the database id). */
function pk_user_handle(int $uid): string
{
    return hash_hmac('sha256', 'insight-passkey-user:' . $uid, app_key(), true);
}

/* ------------------------------------------------------------------ database helpers */
function pk_list(int $uid): array
{
    $st = db()->prepare('SELECT id, cred_id, transports, label, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY id');
    $st->execute([$uid]);
    return $st->fetchAll();
}

function pk_count(int $uid): int
{
    $st = db()->prepare('SELECT COUNT(*) FROM passkeys WHERE user_id = ?');
    $st->execute([$uid]);
    return (int)$st->fetchColumn();
}

/** Who may add a passkey right now: a logged-in account, or the account that was created a moment ago in this browser. */
function pk_enroll_uid(): int
{
    if (!empty($_SESSION['uid']) && ($_SESSION['utype'] ?? '') === 'mfa') return (int)$_SESSION['uid'];
    $s = $_SESSION['passkey_setup'] ?? null;
    if ($s && time() - (int)$s['at'] <= FLOW_TTL) return (int)$s['uid'];
    fail('Your session expired. Log in to add a passkey.', 401, ['expired' => true]);
}

function pk_transports(mixed $t): string
{
    if (!is_array($t)) return '';
    $ok = array_values(array_intersect(array_map('strval', $t), ['usb', 'nfc', 'ble', 'internal', 'hybrid', 'smart-card']));
    return implode(',', array_unique($ok));
}

/* ------------------------------------------------------------------ shared checks on clientDataJSON */
function pk_check_client_data(string $raw, string $type, string $challenge): ?string
{
    $cd = json_decode($raw, true);
    if (!is_array($cd) || ($cd['type'] ?? '') !== $type) return 'That passkey response was not valid.';
    if (!hash_equals($challenge, (string)($cd['challenge'] ?? ''))) return 'That passkey response did not match this request. Please try again.';
    if (!hash_equals(wa_context()['origin'], (string)($cd['origin'] ?? ''))) return 'The passkey was created for a different web address. Open the site at its normal address and try again.';
    if (!empty($cd['crossOrigin'])) return 'Passkeys cannot be used from inside another page.';
    return null;
}

/* ------------------------------------------------------------------ add a passkey. Returns an error message, or null on success. */
function pk_register(int $uid): ?string
{
    try {
        $challenge = pk_take_challenge('create', $uid);
        if ($challenge === null) return 'That took too long. Please try adding the passkey again.';

        $id  = b64u_dec(str('id', 1400));
        $cdj = b64u_dec(str('clientDataJSON', 6000));
        $att = b64u_dec(str('attestationObject', 40000));
        if ($id === null || $cdj === null || $att === null) return 'That passkey response could not be read.';
        if ($err = pk_check_client_data($cdj, 'webauthn.create', $challenge)) return $err;

        $pos = 0;
        $obj = cbor_decode($att, $pos);
        if (!is_array($obj) || !is_string($obj['authData'] ?? null)) return 'That passkey response could not be read.';
        $auth = pk_parse_auth_data($obj['authData']);

        if (!hash_equals(hash('sha256', wa_context()['rpId'], true), $auth['rpIdHash'])) return 'The passkey belongs to a different site.';
        if (!($auth['flags'] & 0x01)) return 'The passkey was not confirmed by you. Please try again.';
        if (!($auth['flags'] & 0x04)) return 'Your device did not check your fingerprint, face or PIN. Please try again and finish the screen-lock prompt.';
        if ($auth['cred'] === null || !hash_equals($auth['cred']['id'], $id)) return 'That passkey response could not be read.';

        $key = pk_cose_to_pem($auth['cred']['key']);
        if ($key === null) return 'This passkey uses a key type inSight does not support. Please choose a different passkey provider.';

        if (pk_count($uid) >= PK_MAX_PER_USER) return 'You already have the maximum number of passkeys (' . PK_MAX_PER_USER . ').';

        $transports = pk_transports(input()['transports'] ?? []);
        try {
            db()->prepare('INSERT INTO passkeys (user_id, cred_hash, cred_id, public_key, alg, sign_count, transports, label, created_at)
                           VALUES (?,?,?,?,?,?,?,?,?)')
                ->execute([$uid, hash('sha256', $id), b64u_enc($id), $key['pem'], $key['alg'], $auth['signCount'],
                           $transports !== '' ? $transports : null, 'Passkey added ' . gmdate('M j, Y'), now()]);
        } catch (PDOException $e) {
            if (is_duplicate($e)) return 'This passkey is already saved on an account.';
            throw $e;
        }
        return null;
    } catch (RuntimeException $e) {
        return 'That passkey response could not be read.';
    }
}

/* ------------------------------------------------------------------ use a passkey. Returns an error message, or null when the signature is valid. */
function pk_authenticate(int $uid): ?string
{
    try {
        $challenge = pk_take_challenge('get', $uid);
        if ($challenge === null) return 'That took too long. Please try again.';

        $id   = b64u_dec(str('id', 1400));
        $cdj  = b64u_dec(str('clientDataJSON', 6000));
        $ad   = b64u_dec(str('authenticatorData', 4000));
        $sig  = b64u_dec(str('signature', 2000));
        if ($id === null || $cdj === null || $ad === null || $sig === null) return 'That passkey response could not be read.';

        // The passkey has to belong to the account that is recovering.
        $st = db()->prepare('SELECT * FROM passkeys WHERE cred_hash = ? AND user_id = ?');
        $st->execute([hash('sha256', $id), $uid]);
        $row = $st->fetch();
        if (!$row) return 'That passkey is not saved on this account.';

        if ($err = pk_check_client_data($cdj, 'webauthn.get', $challenge)) return $err;

        $auth = pk_parse_auth_data($ad);
        if (!hash_equals(hash('sha256', wa_context()['rpId'], true), $auth['rpIdHash'])) return 'The passkey belongs to a different site.';
        if (!($auth['flags'] & 0x01)) return 'The passkey was not confirmed by you. Please try again.';
        if (!($auth['flags'] & 0x04)) return 'Your device did not check your fingerprint, face or PIN. Please try again.';

        $signed = $ad . hash('sha256', $cdj, true);
        if (openssl_verify($signed, $sig, $row['public_key'], OPENSSL_ALGO_SHA256) !== 1) return 'That passkey could not be verified.';

        // Signature counter: many passkey providers always send 0, so only compare when one side is non-zero.
        $new = (int)$auth['signCount'];
        $old = (int)$row['sign_count'];
        if (($new !== 0 || $old !== 0) && $new <= $old) return 'This passkey looks like a copy and was refused. Please use another recovery method.';

        db()->prepare('UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?')->execute([$new, now(), $row['id']]);
        return null;
    } catch (RuntimeException $e) {
        return 'That passkey response could not be read.';
    }
}
