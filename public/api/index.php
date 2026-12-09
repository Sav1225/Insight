<?php
declare(strict_types=1);

require __DIR__ . '/lib.php';

$action = $_GET['action'] ?? '';
$method = $_SERVER['REQUEST_METHOD'];

// POST requests must be JSON. A cross-site form cannot send that, which blocks CSRF.
if ($method === 'POST' && stripos($_SERVER['CONTENT_TYPE'] ?? '', 'application/json') !== 0) {
    fail('Bad request.', 415);
}

try {
    switch ($action) {

        /* ============================================================ session */
        case 'me': {
            if (empty($_SESSION['uid'])) out(['ok' => true, 'loggedIn' => false]);
            $table = $_SESSION['utype'] === 'nomfa' ? 'users_nomfa' : 'users';
            $st = db()->prepare("SELECT full_name, email, email_enc FROM $table WHERE id = ?");
            $st->execute([$_SESSION['uid']]);
            $u = $st->fetch();
            if (!$u) { $_SESSION = []; out(['ok' => true, 'loggedIn' => false]); }
            $u = pii_open($u);
            out(['ok' => true, 'loggedIn' => true, 'name' => $u['full_name'], 'email' => $u['email'], 'mode' => $_SESSION['utype']]);
        }

        case 'logout': {
            $_SESSION = [];
            session_regenerate_id(true);
            out(['ok' => true]);
        }

        /* ============================================================ sign up (with authenticator) */
        case 'signup_prepare': {
            // New authenticator secret for this sign-up. (Backup codes are made later, in Settings.)
            $secret = totp_new_secret();
            $_SESSION['signup'] = ['secret' => $secret, 'verified_step' => null];
            out(['ok' => true, 'secret' => $secret]);
        }

        case 'signup_totp_check': {
            $s = $_SESSION['signup'] ?? null;
            if (!$s) fail('Please reload the page.', 400);
            $scope = 'signup:' . session_id();
            guard_lock($scope);
            $r = totp_check($s['secret'], str('code', 12), -1);
            if (!$r['ok']) {
                $left = lock_fail($scope, 5, 60);
                if ($left === 0) fail_locked('codes');
                fail('That code doesn’t match. Check the newest code in your app and that your phone’s date & time is set to automatic.', 400, ['attemptsLeft' => $left]);
            }
            lock_clear($scope);
            $_SESSION['signup']['verified_step'] = $r['step'];
            out(['ok' => true]);
        }

        case 'signup': {
            $s = $_SESSION['signup'] ?? null;
            if (!$s || $s['verified_step'] === null) fail('Please add the account to your authenticator app and verify a code first.', 400, ['field' => 'authCode']);

            [$first, $middle, $last] = read_name_parts();
            $name = compose_full_name($first, $middle, $last);
            $username = norm_username(str('username', 30));
            $email = norm_email(str('email', 190));
            $phone = norm_phone(str('phone', 20));
            $pw = str('password', 200);
            $question = str('question', 255);
            $answer = norm_answer(str('answer', 255));

            if ($p = username_problem($username)) fail($p, 400, ['field' => 'username']);
            if (!valid_email($email)) fail('Please enter a valid email address.', 400, ['field' => 'email']);
            if (!$phone) fail('Enter a valid PH mobile number, for example 9171234567.', 400, ['field' => 'phone']);
            if ($p = password_problem($pw)) fail($p, 400, ['field' => 'password']);
            if (!in_array($question, QUESTIONS, true)) fail('Please choose a recovery question.', 400, ['field' => 'question']);
            if (mb_strlen($answer) < 3) fail('Please enter your answer (at least 3 characters).', 400, ['field' => 'answer']);
            if (user_by_email($email)) fail('An account with this email already exists.', 409, ['field' => 'email']);
            ensure_identity_free(name_hash($first, $middle, $last), $phone, $username);

            $pdo = db();
            $pdo->beginTransaction();
            try {
                $ins = $pdo->prepare('INSERT INTO users (full_name, first_name, middle_name, last_name, name_hash, email, email_enc, phone, phone_hash, username, password_hash, question, answer_hash, totp_secret_enc, totp_last_step, created_at)
                               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id');
                $ins->execute([pii_enc($name), pii_enc($first), $middle !== '' ? pii_enc($middle) : null, pii_enc($last), name_hash($first, $middle, $last),
                               email_hash($email), pii_enc($email), pii_enc($phone), phone_hash($phone), $username, pw_hash($pw), $question,
                               pw_hash($answer), enc_secret($s['secret']), $s['verified_step'], now()]);
                $uid = (int)$ins->fetchColumn();
                $pdo->commit();
            } catch (Throwable $e) {
                if ($pdo->inTransaction()) $pdo->rollBack();
                if ($e instanceof PDOException && is_duplicate($e)) { [$msg, $field] = duplicate_info($e); fail($msg, 409, ['field' => $field]); }
                throw $e;
            }
            unset($_SESSION['signup']);
            // Lets the "Add a passkey? (optional)" pop-up register one for this new account (valid for 15 minutes, this browser only).
            $_SESSION['passkey_setup'] = ['uid' => $uid, 'at' => time()];
            out(['ok' => true]);
        }

        /* ============================================================ login (password, then authenticator) */
        case 'login': {
            $ident = str('identifier', 190) ?: str('email', 190);   // email, phone number or username ("email" = older pages)
            $pw = str('password', 200);
            if (trim($ident) === '' || $pw === '') fail('Please enter your email, phone number or username, and your password.');

            $u = login_lookup('users', $ident);
            // Lock per ACCOUNT (not per thing typed), so trying the email, phone and username in turn does not add attempts.
            $scope = 'pw:' . ($u ? norm_email((string)$u['email']) : norm_email($ident));
            guard_lock($scope);
            if (!$u) fail('No account found. Please check what you typed or sign up first.', 404);
            if (!pw_verify($pw, $u['password_hash'])) {
                $left = lock_fail($scope, 5, 60);
                if ($left === 0) fail_locked();
                fail('Incorrect login details or password.', 401, ['attemptsLeft' => $left]);
            }
            if (pw_is_legacy($u['password_hash'])) db()->prepare('UPDATE users SET password_hash = ? WHERE id = ?')->execute([pw_hash($pw), $u['id']]);
            lock_clear($scope);
            begin_flow((int)$u['id'], 'login');
            out(['ok' => true, 'next' => 'verify-method.html']);
        }

        // Login step 2: the person picks HOW to verify (authenticator app, email code, SMS code or passkey)
        case 'login_method': {
            $p = pending('login');
            $u = user_by_id((int)$p['uid']);
            if (!$u) fail('Your session expired. Please start again.', 401, ['expired' => true]);
            $how = str('method', 30);
            if (!in_array($how, ['authenticator', 'email', 'sms', 'passkey'], true)) fail('Unknown verification method.');
            if ($how === 'passkey' && pk_count((int)$u['id']) === 0) {
                fail('This account has no passkey yet. Please choose another method.', 400, ['noPasskey' => true]);
            }
            // Picking the same code method again within 30 s reuses the code that was just sent
            $recent = function (string $key) use ($u): bool {
                $c = $_SESSION[$key] ?? null;
                return $c && (int)$c['uid'] === (int)$u['id'] && time() - $c['sent'] < 30 && time() < $c['exp'];
            };
            if ($how === 'email') { if (!$recent('reset_email')) send_reset_email_code($u, 'otp'); out(['ok' => true, 'next' => 'email-code.html']); }
            if ($how === 'sms')   { if (!$recent('reset_sms'))   send_reset_sms_code($u, 'otp');   out(['ok' => true, 'next' => 'sms-code.html']); }
            out(['ok' => true, 'next' => $how === 'passkey' ? 'passkey.html' : 'verify.html']);
        }

        case 'verify_state': {
            $p = pending();
            $u = user_by_id((int)$p['uid']);
            if (!$u) fail('Your session expired. Please start again.', 401, ['expired' => true]);
            $res = ['ok' => true, 'flow' => $p['flow'], 'email' => $u['email'], 'hasAuthenticator' => (bool)$u['totp_secret_enc'], 'needsEnroll' => false];
            if (!$u['totp_secret_enc'] && $p['flow'] === 'login') {
                // Old account (created before authenticator support): one-time setup right after the password step
                if (empty($_SESSION['enroll_secret'])) $_SESSION['enroll_secret'] = totp_new_secret();
                $res['needsEnroll'] = true;
                $res['secret'] = $_SESSION['enroll_secret'];
                $res['uri'] = otpauth_uri($u['email'], $_SESSION['enroll_secret']);
            }
            out($res);
        }

        // Used by the "Authenticator app" and "SMS code" screens (login and password reset)
        case 'verify_totp': {
            $p = pending();
            $u = user_by_id((int)$p['uid']);
            if (!$u) fail('Your session expired. Please start again.', 401, ['expired' => true]);

            $scope = 'totp:' . $u['id'];
            guard_lock($scope);

            $enrolling = false;
            if ($u['totp_secret_enc']) {
                $secret = dec_secret($u['totp_secret_enc']);
                if (!$secret) fail('The stored authenticator secret could not be read.', 500);
                $last = (int)$u['totp_last_step'];
            } elseif ($p['flow'] === 'login' && !empty($_SESSION['enroll_secret'])) {
                $secret = $_SESSION['enroll_secret'];
                $last = -1;
                $enrolling = true;
            } else {
                fail('This account has no authenticator app connected. Please use a different recovery method.', 400, ['noAuthenticator' => true]);
            }

            $r = totp_check($secret, str('code', 12), $last);
            if (!$r['ok']) {
                if ($r['reused']) fail('That code was already used. Wait for the next code in your app (it changes every 30 seconds).', 400, ['reused' => true]);
                $left = lock_fail($scope, 5, 60);
                if ($left === 0) fail_locked('codes');
                fail("Invalid code. $left attempt(s) left. Check the newest code in your app.", 400, ['attemptsLeft' => $left]);
            }

            // Burn the code (and save the secret for old accounts). The WHERE clause stops two parallel requests from both succeeding.
            $st = db()->prepare('UPDATE users SET totp_last_step = ?' . ($enrolling ? ', totp_secret_enc = ?' : '') . ' WHERE id = ? AND totp_last_step < ?');
            $enrolling ? $st->execute([$r['step'], enc_secret($secret), $u['id'], $r['step']]) : $st->execute([$r['step'], $u['id'], $r['step']]);
            if ($st->rowCount() === 0) fail('That code was already used. Wait for the next code in your app (it changes every 30 seconds).', 400, ['reused' => true]);
            lock_clear($scope);

            if ($p['flow'] === 'login') {
                complete_login((int)$u['id'], 'mfa');
                out(['ok' => true, 'next' => 'dashboard.html']);
            }
            authorize_reset((int)$u['id'], 'mfa', 'authenticator');
            out(['ok' => true, 'next' => 'reset-password.html']);
        }

        /* ============================================================ forgot password */
        case 'recovery_begin': {
            $email = norm_email(str('email', 190));
            $how = str('method', 30);
            if (!valid_email($email)) fail('Please enter the email address of your account first.');
            if (!in_array($how, ['authenticator', 'sms', 'passkey', 'recovery-code', 'security-question', 'email'], true)) fail('Unknown recovery method.');
            $u = user_by_email($email);
            if (!$u) fail('No account found for this email.', 404);
            $smsReal = $how === 'sms' && sms_enabled();   // real text message, no authenticator needed
            if (!$smsReal && in_array($how, ['authenticator', 'sms'], true) && !$u['totp_secret_enc']) {
                fail('This account has no authenticator app connected yet. Log in once to connect it, or choose another method.', 400, ['noAuthenticator' => true]);
            }
            if ($how === 'passkey' && pk_count((int)$u['id']) === 0) {
                fail('This account has no passkey yet. Please choose another recovery method.', 400, ['noPasskey' => true]);
            }
            if ($how === 'recovery-code') {
                $left = db()->prepare('SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL');
                $left->execute([(int)$u['id']]);
                if ((int)$left->fetchColumn() === 0) {
                    fail('This account has no unused backup codes. Log in and generate new ones in Settings, or choose another method.', 400, ['noCodes' => true]);
                }
            }
            begin_flow((int)$u['id'], 'reset');
            if ($how === 'email') send_reset_email_code($u);
            if ($smsReal) { send_reset_sms_code($u); out(['ok' => true, 'next' => 'sms-code.html']); }
            out(['ok' => true]);
        }

        // SMS code option (texted from your own number via api/sms.php): resend, state, and verify
        case 'reset_sms_resend': {
            $p = pending();
            $u = user_by_id((int)$p['uid']);
            if (!$u) fail('Your session expired. Please start again.', 401, ['expired' => true]);
            send_reset_sms_code($u, $p['flow'] === 'login' ? 'otp' : 'reset');
            out(['ok' => true, 'shown' => mask_phone($u['phone'])]);
        }

        case 'reset_sms_state': {
            $p = pending();
            $u = user_by_id((int)$p['uid']);
            $c = $_SESSION['reset_sms'] ?? null;
            if (!$u || !$c || (int)$c['uid'] !== (int)$u['id']) fail('Your session expired. Please start again.', 401, ['expired' => true]);
            out(['ok' => true, 'flow' => $p['flow'], 'shown' => mask_phone($u['phone']), 'wait' => max(0, 30 - (time() - $c['sent']))]);
        }

        case 'reset_sms_verify': {
            $p = pending();
            $c = $_SESSION['reset_sms'] ?? null;
            if (!$c || (int)$c['uid'] !== (int)$p['uid']) fail('Please request a code first.', 400, ['expired' => true]);
            if (time() > $c['exp']) fail('The code expired. Please request a new one.', 400, ['codeExpired' => true]);
            $scope = 'reset_sms:' . (int)$c['uid'];
            guard_lock($scope);
            $code = preg_replace('/\D/', '', str('code', 10));
            if (strlen($code) !== 6) fail('Please enter all 6 digits.');
            if (!password_verify($code, $c['hash'])) {
                $left = lock_fail($scope, 5, 60);
                if ($left === 0) fail_locked('codes');
                fail("Invalid code. $left attempt(s) left.", 400, ['attemptsLeft' => $left]);
            }
            lock_clear($scope);
            unset($_SESSION['reset_sms']);   // single use
            if ($p['flow'] === 'login') { complete_login((int)$c['uid'], 'mfa'); out(['ok' => true, 'next' => 'dashboard.html']); }
            authorize_reset((int)$c['uid'], 'mfa', 'sms');
            out(['ok' => true, 'next' => 'reset-password.html']);
        }

        // Email code option: resend, state, and verify (the code itself is only ever sent by email)
        case 'reset_email_resend': {
            $p = pending();
            $u = user_by_id((int)$p['uid']);
            if (!$u) fail('Your session expired. Please start again.', 401, ['expired' => true]);
            send_reset_email_code($u, $p['flow'] === 'login' ? 'otp' : 'reset');
            out(['ok' => true, 'shown' => mask_email($u['email'])]);
        }

        case 'reset_email_state': {
            $p = pending();
            $u = user_by_id((int)$p['uid']);
            $c = $_SESSION['reset_email'] ?? null;
            if (!$u || !$c || (int)$c['uid'] !== (int)$u['id']) fail('Your session expired. Please start again.', 401, ['expired' => true]);
            out(['ok' => true, 'flow' => $p['flow'], 'shown' => mask_email($u['email']), 'wait' => max(0, 30 - (time() - $c['sent']))]);
        }

        case 'reset_email_verify': {
            $p = pending();
            $c = $_SESSION['reset_email'] ?? null;
            if (!$c || (int)$c['uid'] !== (int)$p['uid']) fail('Please request a code first.', 400, ['expired' => true]);
            if (time() > $c['exp']) fail('The code expired. Please request a new one.', 400, ['codeExpired' => true]);
            $scope = 'reset_email:' . (int)$c['uid'];
            guard_lock($scope);
            $code = preg_replace('/\D/', '', str('code', 10));
            if (strlen($code) !== 6) fail('Please enter all 6 digits.');
            if (!password_verify($code, $c['hash'])) {
                $left = lock_fail($scope, 5, 60);
                if ($left === 0) fail_locked('codes');
                fail("Invalid code. $left attempt(s) left.", 400, ['attemptsLeft' => $left]);
            }
            lock_clear($scope);
            unset($_SESSION['reset_email']);   // single use
            if ($p['flow'] === 'login') { complete_login((int)$c['uid'], 'mfa'); out(['ok' => true, 'next' => 'dashboard.html']); }
            authorize_reset((int)$c['uid'], 'mfa', 'email');
            out(['ok' => true, 'next' => 'reset-password.html']);
        }

        /* ============================================================ passkeys */
        // Add a passkey: right after sign-up (pop-up) or from a logged-in account.
        case 'passkey_reg_options': {
            $uid = pk_enroll_uid();
            $u = user_by_id($uid);
            if (!$u) fail('Your session expired. Please start again.', 401, ['expired' => true]);
            $ctx = wa_context();
            $exclude = array_map(fn($r) => ['type' => 'public-key', 'id' => $r['cred_id']], pk_list($uid));   // do not register the same device twice
            out(['ok' => true, 'publicKey' => [
                'challenge'              => pk_new_challenge('create', $uid),
                'rp'                     => ['name' => WEBAUTHN_RP_NAME, 'id' => $ctx['rpId']],
                'user'                   => ['id' => b64u_enc(pk_user_handle($uid)), 'name' => $u['email'], 'displayName' => $u['full_name']],
                'pubKeyCredParams'       => [['type' => 'public-key', 'alg' => -7], ['type' => 'public-key', 'alg' => -257]],
                'excludeCredentials'     => $exclude,
                'authenticatorSelection' => ['residentKey' => 'preferred', 'userVerification' => 'required'],
                'attestation'            => 'none',
                'timeout'                => 120000,
            ]]);
        }

        case 'passkey_reg_verify': {
            $uid = pk_enroll_uid();
            if ($err = pk_register($uid)) fail($err, 400, ['retry' => true]);
            unset($_SESSION['passkey_setup']);   // the sign-up pop-up is done
            out(['ok' => true, 'count' => pk_count($uid)]);
        }

        // Recover with a passkey (Forgot password -> Passkey)
        case 'passkey_auth_options': {
            $p = pending();
            $uid = (int)$p['uid'];
            guard_lock('passkey:' . $uid);
            $keys = pk_list($uid);
            if (!$keys) fail('This account has no passkey yet. Please choose another recovery method.', 400, ['noPasskey' => true]);
            $allow = array_map(function ($r) {
                $item = ['type' => 'public-key', 'id' => $r['cred_id']];
                $t = !empty($r['transports']) ? explode(',', $r['transports']) : [];
                if (!in_array('hybrid', $t, true)) $t[] = 'hybrid';   // lets the browser show the "scan QR code with your phone" option
                $item['transports'] = $t;
                return $item;
            }, $keys);
            out(['ok' => true, 'publicKey' => [
                'challenge'        => pk_new_challenge('get', $uid),
                'rpId'             => wa_context()['rpId'],
                'allowCredentials' => $allow,
                'userVerification' => 'required',
                'timeout'          => 120000,
            ]]);
        }

        case 'passkey_auth_verify': {
            $p = pending();
            $uid = (int)$p['uid'];
            $scope = 'passkey:' . $uid;
            guard_lock($scope);
            if ($err = pk_authenticate($uid)) {
                $left = lock_fail($scope, 5, 60);
                if ($left === 0) fail_locked('passkey attempts');
                fail($err . " $left attempt(s) left.", 400, ['attemptsLeft' => $left]);
            }
            lock_clear($scope);
            if ($p['flow'] === 'login') { complete_login($uid, 'mfa'); out(['ok' => true, 'next' => 'dashboard.html']); }
            authorize_reset($uid, 'mfa', 'passkey');
            out(['ok' => true, 'next' => 'reset-password.html']);
        }

        case 'reset_question': {
            $p = pending('reset');
            $u = user_by_id((int)$p['uid']);
            if (!$u) fail('Your session expired. Please start again.', 401, ['expired' => true]);
            out(['ok' => true, 'question' => $u['question'], 'email' => $u['email']]);
        }

        case 'verify_recovery_code': {
            $p = pending('reset');
            $uid = (int)$p['uid'];
            $scope = 'rc:' . $uid;
            guard_lock($scope);

            $code = preg_replace('/\D/', '', str('code', 10));
            if (strlen($code) !== 3) fail('Please enter all 3 digits.');

            $st = db()->prepare('SELECT id, code_hash, used_at FROM recovery_codes WHERE user_id = ?');
            $st->execute([$uid]);
            $match = null; $usedMatch = false;
            foreach ($st->fetchAll() as $row) {
                if (pw_verify($code, $row['code_hash'])) {
                    if ($row['used_at'] === null) { $match = $row; break; }
                    $usedMatch = true;
                }
            }
            if ($usedMatch && !$match) fail('This recovery code was already used. Choose an unused code.', 400, ['reused' => true]);
            if (!$match) {
                // 3 wrong tries lock for 60 s, then 120 s, 240 s ... (max 1 h). The 3-digit codes are short, so the lock level is remembered
                // for an hour of quiet (not just 60 s): waiting a minute after each lock does not start the count again.
                $left = lock_fail($scope, 3, 60, true, 3600);
                if ($left === 0) fail_locked('attempts');
                fail("Invalid recovery code. $left attempt(s) left.", 400, ['attemptsLeft' => $left]);
            }
            $use = db()->prepare('UPDATE recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL');
            $use->execute([now(), $match['id']]);
            if ($use->rowCount() === 0) fail('This recovery code was already used. Choose an unused code.', 400, ['reused' => true]);
            lock_clear($scope);
            authorize_reset($uid, 'mfa', 'recovery-code');
            out(['ok' => true, 'next' => 'reset-password.html']);
        }

        case 'verify_answer': {
            $p = pending('reset');
            $u = user_by_id((int)$p['uid']);
            if (!$u) fail('Your session expired. Please start again.', 401, ['expired' => true]);
            $scope = 'qa:' . $u['id'];
            guard_lock($scope);

            $answer = norm_answer(str('answer', 255));
            if ($answer === '') fail('Please enter your answer.');
            if (!pw_verify($answer, $u['answer_hash'])) {
                $left = lock_fail($scope, 3, 60);
                if ($left === 0) fail_locked('attempts');
                fail("Incorrect answer. $left attempt(s) left.", 400, ['attemptsLeft' => $left]);
            }
            lock_clear($scope);
            authorize_reset((int)$u['id'], 'mfa', 'security-question');
            out(['ok' => true, 'next' => 'reset-password.html']);
        }

        case 'reset_state': {
            $r = $_SESSION['reset_ok'] ?? null;
            if (!$r || time() - $r['at'] > FLOW_TTL) out(['ok' => true, 'authorized' => false]);
            $table = $r['utype'] === 'nomfa' ? 'users_nomfa' : 'users';
            $st = db()->prepare("SELECT email, email_enc FROM $table WHERE id = ?");
            $st->execute([$r['uid']]);
            $u = $st->fetch();
            $u = $u ? pii_open($u) : null;
            out(['ok' => true, 'authorized' => (bool)$u, 'email' => $u['email'] ?? '', 'mode' => $r['utype']]);
        }

        case 'reset_password': {
            $r = $_SESSION['reset_ok'] ?? null;
            if (!$r || time() - $r['at'] > FLOW_TTL) fail('Your session expired. Please start the password reset again.', 401, ['expired' => true]);
            $pw = str('password', 200);
            if ($p = password_problem($pw)) fail($p, 400, ['field' => 'password']);

            $table = $r['utype'] === 'nomfa' ? 'users_nomfa' : 'users';
            $st = db()->prepare("UPDATE $table SET password_hash = ? WHERE id = ?");
            $st->execute([pw_hash($pw), $r['uid']]);

            $sel = db()->prepare("SELECT email, email_enc FROM $table WHERE id = ?");
            $sel->execute([$r['uid']]);
            $erow = $sel->fetch();
            $email = $erow ? (string)pii_open($erow)['email'] : '';
            if ($r['utype'] === 'mfa') lock_clear('pw:' . $email);
            else lock_clear('nomfa:' . $email);

            $_SESSION = [];
            session_regenerate_id(true);
            out(['ok' => true, 'email' => $email, 'mode' => $r['utype']]);
        }

        /* ============================================================ "no MFA" demo accounts */
        case 'nomfa_signup': {
            [$first, $middle, $last] = read_name_parts();
            $name = compose_full_name($first, $middle, $last);
            $username = norm_username(str('username', 30));
            $email = norm_email(str('email', 190));
            $phone = norm_phone(str('phone', 20));
            $pw = str('password', 200);
            if ($p = username_problem($username)) fail($p, 400, ['field' => 'username']);
            if (!valid_email($email)) fail('Please enter a valid email address.', 400, ['field' => 'email']);
            if (!$phone) fail('Enter a valid PH mobile number, for example 9171234567.', 400, ['field' => 'phone']);
            if ($p = password_problem($pw)) fail($p, 400, ['field' => 'password']);
            $st = db()->prepare('SELECT 1 FROM users_nomfa WHERE email = ?');
            $st->execute([email_hash($email)]);
            if ($st->fetch()) fail('An account with this email already exists.', 409, ['field' => 'email']);
            ensure_identity_free(name_hash($first, $middle, $last), $phone, $username);
            try {
                db()->prepare('INSERT INTO users_nomfa (full_name, first_name, middle_name, last_name, name_hash, email, email_enc, phone, phone_hash, username, password_hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)')
                    ->execute([pii_enc($name), pii_enc($first), $middle !== '' ? pii_enc($middle) : null, pii_enc($last), name_hash($first, $middle, $last),
                               email_hash($email), pii_enc($email), pii_enc($phone), phone_hash($phone), $username, pw_hash($pw), now()]);
            } catch (PDOException $e) {
                if (is_duplicate($e)) { [$msg, $field] = duplicate_info($e); fail($msg, 409, ['field' => $field]); }
                throw $e;
            }
            out(['ok' => true, 'email' => $email]);
        }

        case 'nomfa_login': {
            $ident = str('identifier', 190) ?: str('email', 190);
            $pw = str('password', 200);
            if (trim($ident) === '' || $pw === '') fail('Please enter your email, phone number or username, and your password.');
            $u = login_lookup('users_nomfa', $ident);
            $scope = 'nomfa:' . ($u ? norm_email((string)$u['email']) : norm_email($ident));
            guard_lock($scope);
            if (!$u) fail('No account found. Please check what you typed or sign up first.', 404);
            if (!pw_verify($pw, $u['password_hash'])) {
                $left = lock_fail($scope, 5, 60);
                if ($left === 0) fail_locked();
                fail('Incorrect login details or password.', 401, ['attemptsLeft' => $left]);
            }
            if (pw_is_legacy($u['password_hash'])) db()->prepare('UPDATE users_nomfa SET password_hash = ? WHERE id = ?')->execute([pw_hash($pw), $u['id']]);
            lock_clear($scope);
            complete_login((int)$u['id'], 'nomfa');
            out(['ok' => true, 'next' => 'dashboard.html']);
        }

        // If MAIL_USER / MAIL_PASS are set in config.php the code is emailed (api/mailer.php). Otherwise it is
        // returned to the page as "demoCode" (clearly labelled as a demo on screen).
        case 'nomfa_find': {
            $how = str('method', 10);
            if (!in_array($how, ['email', 'sms'], true)) fail('Unknown method.');
            if ($how === 'email') {
                $email = norm_email(str('identifier', 190));
                if (!valid_email($email)) fail('Please enter a valid email address.');
                $u = nomfa_by('email', $email);
            } else {
                $phone = norm_phone(str('identifier', 20));
                if (!$phone) fail('Enter a valid PH mobile number, for example 9171234567.');
                $u = nomfa_by('phone', $phone);
            }
            if (!$u) fail('No account found. Check your details or sign up first.', 404);

            // Pick the delivery channel. "SMS" -> text message if a gateway is set up, otherwise email, otherwise demo.
            // "Email" -> email if set up, otherwise demo.
            $channel = 'demo';
            if ($how === 'sms' && sms_enabled()) $channel = 'sms';
            elseif (mail_enabled()) $channel = 'email';
            // Demo mode hands the code to whoever asked for it, so it only runs when ALLOW_DEMO_CODES=1 (local testing).
            if ($channel === 'demo' && !ALLOW_DEMO_CODES) {
                fail('Password reset codes cannot be sent right now (email / SMS is not set up on this server).', 503);
            }

            // Resend cooldown: stops the form being used to flood someone's inbox / phone.
            $prev = $_SESSION['nomfa_code'] ?? null;
            if ($channel !== 'demo' && $prev && time() - ($prev['sent'] ?? 0) < 30 && (int)$prev['uid'] === (int)$u['id']) {
                fail('Please wait ' . (30 - (time() - $prev['sent'])) . ' seconds before asking for another code.', 429, ['wait' => 30 - (time() - $prev['sent'])]);
            }
            // Per-number hourly cap (kept in the database, so clearing cookies does not get around it). Texts can cost money.
            if ($channel === 'sms') {
                $sendScope = 'smssend:' . $u['id'];
                $wait = lock_left($sendScope);
                if ($wait > 0) fail('Too many codes were requested. ' . lock_text($wait), 429, ['locked' => $wait]);
            }

            $code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
            $maskedEmail = $u['email'][0] . '***' . substr($u['email'], strpos($u['email'], '@'));
            $maskedPhone = substr($u['phone'], 0, 3) . ' *** **' . substr($u['phone'], -2);
            $stash = fn(int $ttl) => $_SESSION['nomfa_code'] = ['uid' => (int)$u['id'], 'hash' => password_hash($code, PASSWORD_DEFAULT), 'exp' => time() + $ttl, 'sent' => time()];

            if ($channel === 'sms') {
                lock_fail($sendScope, (int)SMS_MAX_PER_HOUR, 60);   // counts this send; at the cap it locks for 60 s, then 120 s, 240 s ... (max 1 h)
                if (!send_otp_sms($u['phone'], $code, 'reset')) {
                    fail('We could not send the text message right now. Please try again in a moment.', 502);
                }
                $stash(OTP_TTL_MIN * 60);
                out(['ok' => true, 'shown' => $maskedPhone, 'via' => 'sms']);
            }

            if ($channel === 'email') {
                if (!send_otp_email($u['email'], $code, 'reset', $u['full_name'] ?? null)) {
                    fail('We could not send the email right now. Please try again in a moment.', 502);
                }
                $stash(OTP_TTL_MIN * 60);
                out(['ok' => true, 'shown' => $maskedEmail, 'via' => 'email']);
            }

            // Nothing configured: demo mode, code is returned to the page.
            $stash(600);
            out(['ok' => true, 'shown' => $how === 'email' ? $maskedEmail : $maskedPhone, 'demoCode' => $code, 'via' => 'demo']);
        }

        case 'nomfa_code': {
            $c = $_SESSION['nomfa_code'] ?? null;
            if (!$c || time() > $c['exp']) fail('The code expired. Please request a new one.', 400, ['expired' => true]);
            $scope = 'nomfa_code:' . $c['uid'];
            guard_lock($scope);
            $code = preg_replace('/\D/', '', str('code', 10));
            if (strlen($code) !== 6) fail('Please enter all 6 digits.');
            if (!password_verify($code, $c['hash'])) {
                $left = lock_fail($scope, 5, 60);
                if ($left === 0) fail_locked('codes');
                fail('Invalid code. Please try again.', 400, ['attemptsLeft' => $left]);
            }
            lock_clear($scope);
            unset($_SESSION['nomfa_code']);
            authorize_reset((int)$c['uid'], 'nomfa', 'code');
            out(['ok' => true]);
        }

        default:
            if (str_starts_with($action, 'settings_')) {        // account settings (api/settings.php)
                require __DIR__ . '/settings.php';
                handle_settings($action);
            }
            fail('Unknown action.', 404);
    }
} catch (Throwable $e) {
    error_log('inSight error: ' . $e->getMessage());
    fail('Something went wrong on the server. Please try again.', 500);
}
