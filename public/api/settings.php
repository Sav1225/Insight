<?php
declare(strict_types=1);

/*
 * inSight - account settings API. index.php loads this file for every "settings_*" action.
 * Needs a logged-in session. Sensitive changes (password, email, phone, security question, backup codes)
 * ask for the CURRENT password first. A new email / phone is confirmed with a 6-digit code sent to it
 * when mail / SMS sending is set up in config.php; otherwise the change applies right after the password check.
 */

/** [row, table, isNoMfa] of the logged-in account. */
function settings_row(): array
{
    if (empty($_SESSION['uid'])) fail('Please log in again.', 401, ['expired' => true]);
    $nomfa = ($_SESSION['utype'] ?? '') === 'nomfa';
    $t = $nomfa ? 'users_nomfa' : 'users';
    $st = db()->prepare("SELECT * FROM $t WHERE id = ?");
    $st->execute([(int)$_SESSION['uid']]);
    $r = $st->fetch();
    if (!$r) fail('Please log in again.', 401, ['expired' => true]);
    return [pii_open($r), $t, $nomfa];
}

function settings_confirm_password(array $u, string $t): void
{
    $pw = str('currentPassword', 200);
    if ($pw === '') fail('Please enter your current password.', 400, ['field' => 'currentPassword']);
    $scope = 'setpw:' . $t . ':' . $u['id'];
    guard_lock($scope);
    if (!pw_verify($pw, $u['password_hash'])) {
        $left = lock_fail($scope, 5, 60);
        if ($left === 0) fail_locked();
        fail('Your current password is not correct.', 400, ['field' => 'currentPassword', 'attemptsLeft' => $left]);
    }
    lock_clear($scope);
}

/**
 * Email / phone change gate. Returns only when the change may be applied now.
 * Otherwise it answers the request itself: "needsCode" (code sent) or an error.
 */
function settings_verify_change(array $u, string $t, bool $nomfa, string $kind, string $value, bool $channel): void
{
    $code = preg_replace('/\D/', '', str('code', 10));

    if ($code === '') {                                       // step 1: password, then (if possible) send a code to the NEW address
        settings_confirm_password($u, $t);
        if (!$channel) return;
        $prev = $_SESSION['chg'] ?? null;
        if ($prev && time() - (int)$prev['sent'] < 30) {
            fail('Please wait ' . (30 - (time() - (int)$prev['sent'])) . ' seconds before asking for another code.', 429);
        }
        $c = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
        if ($kind === 'email') {
            if (!send_otp_email($value, $c, 'otp', $u['full_name'])) fail('We could not send the email right now. Please try again in a moment.', 502);
        } else {
            $sc = $nomfa ? 'smssend:' . $u['id'] : 'smssend:mfa:' . $u['id'];
            $wait = lock_left($sc);
            if ($wait > 0) fail('Too many codes were requested. ' . lock_text($wait), 429, ['locked' => $wait]);
            lock_fail($sc, (int)SMS_MAX_PER_HOUR, 60);
            if (!send_otp_sms($value, $c, 'otp')) fail('We could not send the text message right now. Please try again in a moment.', 502);
        }
        $_SESSION['chg'] = ['uid' => (int)$u['id'], 'kind' => $kind, 'value' => $value, 'hash' => password_hash($c, PASSWORD_DEFAULT),
                            'exp' => time() + OTP_TTL_MIN * 60, 'sent' => time()];
        out(['ok' => true, 'needsCode' => true, 'shown' => $kind === 'email' ? mask_email($value) : mask_phone($value)]);
    }

    $s = $_SESSION['chg'] ?? null;                            // step 2: check the code
    if (!$s || $s['kind'] !== $kind || (int)$s['uid'] !== (int)$u['id'] || !hash_equals((string)$s['value'], $value)) {
        fail('Please request a new code first.', 400, ['expired' => true]);
    }
    if (time() > (int)$s['exp']) fail('The code expired. Please request a new one.', 400, ['codeExpired' => true]);
    $scope = 'setcode:' . $t . ':' . $u['id'];
    guard_lock($scope);
    if (strlen($code) !== 6) fail('Please enter all 6 digits.', 400, ['field' => 'code']);
    if (!password_verify($code, (string)$s['hash'])) {
        $left = lock_fail($scope, 5, 60);
        if ($left === 0) fail_locked('codes');
        fail("Invalid code. $left attempt(s) left.", 400, ['field' => 'code']);
    }
    lock_clear($scope);
    unset($_SESSION['chg']);                                  // single use
}

/** The "id" sent by the page, as a positive integer (accepts 12 or "12"; anything else becomes 0, which matches nothing). */
function settings_id_input(): int
{
    $v = input()['id'] ?? 0;
    return (is_int($v) || (is_string($v) && ctype_digit($v) && strlen($v) <= 12)) ? (int)$v : 0;
}

/** The account's passkeys, shaped for the Settings page. */
function settings_passkeys(int $uid): array
{
    return array_map(fn($r) => [
        'id'        => (int)$r['id'],
        'label'     => (string)$r['label'],
        'created'   => $r['created_at'],
        'lastUsed'  => $r['last_used_at'],
        'transports' => (string)($r['transports'] ?? ''),
    ], pk_list($uid));
}

function handle_settings(string $action): void
{
    [$u, $t, $nomfa] = settings_row();
    $uid = (int)$u['id'];

    switch ($action) {

        case 'settings_get': {
            // Accounts made before first/last names existed only have full_name: split it (last word = last name).
            $fn = (string)($u['first_name'] ?? ''); $mn = (string)($u['middle_name'] ?? ''); $ln = (string)($u['last_name'] ?? '');
            if ($fn === '' && $ln === '') {
                $w = preg_split('/\s+/u', trim((string)$u['full_name'])) ?: [];
                $ln = count($w) > 1 ? (string)array_pop($w) : '';
                $fn = implode(' ', $w);
            }
            $o = ['ok' => true, 'mode' => $nomfa ? 'nomfa' : 'mfa', 'name' => $u['full_name'], 'username' => (string)($u['username'] ?? ''),
                  'firstName' => $fn, 'middleName' => $mn, 'lastName' => $ln,
                  'email' => $u['email'], 'phone' => $u['phone'], 'created' => $u['created_at'],
                  'mailCode' => mail_enabled(), 'smsCode' => sms_enabled()];
            if (!$nomfa) {
                $st = db()->prepare('SELECT COUNT(*) AS total, COALESCE(SUM(CASE WHEN used_at IS NULL THEN 1 ELSE 0 END), 0) AS unused FROM recovery_codes WHERE user_id = ?');
                $st->execute([$uid]);
                $c = $st->fetch();
                $o += ['question' => $u['question'], 'questions' => QUESTIONS, 'codesTotal' => (int)$c['total'], 'codesUnused' => (int)$c['unused'],
                       'passkeys' => settings_passkeys($uid), 'passkeyMax' => (int)PK_MAX_PER_USER];
            }
            out($o);
        }

        // Rename one of the logged-in account's passkeys. Only the label changes; the key itself is untouched.
        case 'settings_passkey_rename': {
            if ($nomfa) fail('Passkeys are only available for accounts with an authenticator app.', 400);
            $label = trim((string)preg_replace('/[\x00-\x1F\x7F]+/u', ' ', str('label', 200)));
            if (mb_strlen($label) < 1 || mb_strlen($label) > 40) fail('Give the passkey a name of 1 to 40 characters.', 400, ['field' => 'label']);
            $st = db()->prepare('UPDATE passkeys SET label = ? WHERE id = ? AND user_id = ?');
            $st->execute([$label, settings_id_input(), $uid]);
            if ($st->rowCount() < 1) fail('That passkey was not found. It may already have been removed.', 404);
            out(['ok' => true]);
        }

        // Remove a passkey. Asks for the CURRENT password first, like the other sensitive changes.
        case 'settings_passkey_delete': {
            if ($nomfa) fail('Passkeys are only available for accounts with an authenticator app.', 400);
            settings_confirm_password($u, $t);
            $st = db()->prepare('DELETE FROM passkeys WHERE id = ? AND user_id = ?');
            $st->execute([settings_id_input(), $uid]);
            if ($st->rowCount() < 1) fail('That passkey was not found. It may already have been removed.', 404);
            out(['ok' => true]);
        }

        case 'settings_profile': {
            [$first, $middle, $last] = read_name_parts();
            $un = norm_username(str('username', 30));
            if ($p = username_problem($un)) fail($p, 400, ['field' => 'username']);
            $nh = name_hash($first, $middle, $last);
            ensure_identity_free($nh, (string)$u['phone'], $un, $t, $uid);   // ignores this account's own row
            try {
                db()->prepare("UPDATE $t SET full_name = ?, first_name = ?, middle_name = ?, last_name = ?, name_hash = ?, username = ? WHERE id = ?")
                    ->execute([pii_enc(compose_full_name($first, $middle, $last)), pii_enc($first), $middle !== '' ? pii_enc($middle) : null, pii_enc($last), $nh, $un, $uid]);
            } catch (PDOException $e) {
                if (is_duplicate($e)) { [$msg, $field] = duplicate_info($e); fail($msg, 409, ['field' => $field]); }
                throw $e;
            }
            out(['ok' => true]);
        }

        case 'settings_password': {
            settings_confirm_password($u, $t);
            $new = str('password', 200);
            if ($p = password_problem($new)) fail($p, 400, ['field' => 'password']);
            if (pw_verify($new, $u['password_hash'])) fail('Your new password must be different from the current one.', 400, ['field' => 'password']);
            db()->prepare("UPDATE $t SET password_hash = ? WHERE id = ?")->execute([pw_hash($new), $uid]);
            out(['ok' => true]);
        }

        case 'settings_email': {
            $new = norm_email(str('email', 190));
            if (!valid_email($new)) fail('Please enter a valid email address.', 400, ['field' => 'email']);
            if ($new === norm_email((string)$u['email'])) fail('That is already your email address.', 400, ['field' => 'email']);
            $st = db()->prepare("SELECT id FROM $t WHERE email = ? AND id <> ?");
            $st->execute([email_hash($new), $uid]);
            if ($st->fetch()) fail('An account with this email already exists.', 409, ['field' => 'email']);
            settings_verify_change($u, $t, $nomfa, 'email', $new, mail_enabled());
            try {
                db()->prepare("UPDATE $t SET email = ?, email_enc = ? WHERE id = ?")->execute([email_hash($new), pii_enc($new), $uid]);
            } catch (PDOException $e) {
                if (is_duplicate($e)) fail('An account with this email already exists.', 409, ['field' => 'email']);
                throw $e;
            }
            out(['ok' => true]);
        }

        case 'settings_phone': {
            $new = norm_phone(str('phone', 20));
            if (!$new) fail('Enter a valid PH mobile number, for example 9171234567.', 400, ['field' => 'phone']);
            if ($new === (string)$u['phone']) fail('That is already your phone number.', 400, ['field' => 'phone']);
            $self = $t === 'users' ? 'users' : 'users_nomfa';
            foreach (['users', 'users_nomfa'] as $tbl) {
                $q = db()->prepare("SELECT 1 FROM $tbl WHERE phone_hash = ?" . ($tbl === $self ? ' AND id <> ?' : ''));
                $q->execute($tbl === $self ? [phone_hash($new), $uid] : [phone_hash($new)]);
                if ($q->fetch()) fail('An account with this phone number already exists.', 409, ['field' => 'phone']);
            }
            settings_verify_change($u, $t, $nomfa, 'phone', $new, sms_enabled());
            if ($nomfa) db()->prepare('UPDATE users_nomfa SET phone = ?, phone_hash = ? WHERE id = ?')->execute([pii_enc($new), phone_hash($new), $uid]);
            else        db()->prepare('UPDATE users SET phone = ?, phone_hash = ? WHERE id = ?')->execute([pii_enc($new), phone_hash($new), $uid]);
            out(['ok' => true]);
        }

        case 'settings_question': {
            if ($nomfa) fail('Not available for this account.', 400);
            settings_confirm_password($u, $t);
            $q = str('question', 255);
            $a = norm_answer(str('answer', 255));
            if (!in_array($q, QUESTIONS, true)) fail('Please choose a recovery question.', 400, ['field' => 'question']);
            if (mb_strlen($a) < 3) fail('Please enter your answer (at least 3 characters).', 400, ['field' => 'answer']);
            db()->prepare('UPDATE users SET question = ?, answer_hash = ? WHERE id = ?')->execute([$q, pw_hash($a), $uid]);
            out(['ok' => true]);
        }

        // Makes 5 new one-time backup codes and throws the old ones away. The plain codes are shown once; only hashes are stored.
        case 'settings_codes': {
            if ($nomfa) fail('Backup codes are only available for accounts with an authenticator app.', 400);
            settings_confirm_password($u, $t);
            $codes = [];
            while (count($codes) < 5) {
                $c = str_pad((string)random_int(0, 999), 3, '0', STR_PAD_LEFT);
                if (!in_array($c, $codes, true)) $codes[] = $c;
            }
            $pdo = db();
            $pdo->beginTransaction();
            try {
                $pdo->prepare('DELETE FROM recovery_codes WHERE user_id = ?')->execute([$uid]);
                $ins = $pdo->prepare('INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)');
                foreach ($codes as $c) $ins->execute([$uid, pw_hash($c)]);
                $pdo->commit();
            } catch (Throwable $e) {
                if ($pdo->inTransaction()) $pdo->rollBack();
                throw $e;
            }
            out(['ok' => true, 'codes' => $codes]);
        }

        default:
            fail('Unknown action.', 404);
    }
}
