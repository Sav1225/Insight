<?php
declare(strict_types=1);
/*
 * inSight - tiny SMTP mailer (no Composer / no extra libraries needed).
 * Sends through your own mailbox using the MAIL_* settings in config.php.
 */

function mail_enabled(): bool
{
    if (MAIL_DRIVER === 'brevo') return BREVO_API_KEY !== '' && valid_email(MAIL_FROM);
    return MAIL_USER !== '' && MAIL_PASS !== '' && MAIL_HOST !== '';
}

/** Send through Brevo's HTTPS API (no SMTP port needed). Returns true on success. */
function send_mail_brevo(string $to, string $subject, string $html, string $text): bool
{
    $payload = json_encode([
        'sender'      => ['name' => mail_clean_header(MAIL_FROM_NAME), 'email' => mail_clean_header(MAIL_FROM)],
        'to'          => [['email' => $to]],
        'subject'     => mail_clean_header($subject),
        'htmlContent' => $html,
        'textContent' => $text,
    ], JSON_UNESCAPED_UNICODE);
    $ch = curl_init(BREVO_API_URL);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $payload,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_TIMEOUT        => 20,
        CURLOPT_HTTPHEADER     => ['api-key: ' . BREVO_API_KEY, 'Content-Type: application/json', 'Accept: application/json'],
    ]);
    $body = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $err  = curl_error($ch);
    curl_close($ch);
    if ($code >= 200 && $code < 300) return true;
    error_log('inSight mailer (brevo): HTTP ' . $code . ' ' . ($err !== '' ? $err : substr((string)$body, 0, 300)));
    return false;
}

/** Read one (possibly multi-line) SMTP reply. Returns [code, text]. */
function smtp_read($fp): array
{
    $text = '';
    while (($line = fgets($fp, 1024)) !== false) {
        $text .= $line;
        if (strlen($line) < 4 || $line[3] !== '-') break;   // "250 " = last line, "250-" = more follows
    }
    return [(int)substr($text, 0, 3), trim($text)];
}

function smtp_cmd($fp, string $cmd, array $okCodes, bool $secret = false): string
{
    fwrite($fp, $cmd . "\r\n");
    [$code, $text] = smtp_read($fp);
    if (!in_array($code, $okCodes, true)) {
        throw new RuntimeException('SMTP "' . ($secret ? '***' : strtok($cmd, ' ')) . '" failed: ' . $text);
    }
    return $text;
}

function mail_clean_header(string $v): string { return trim(preg_replace('/[\r\n]+/', ' ', $v)); }
function mail_encode_header(string $v): string
{
    $v = mail_clean_header($v);
    return preg_match('/[^\x20-\x7E]/', $v) ? '=?UTF-8?B?' . base64_encode($v) . '?=' : $v;
}

/**
 * Send an email. Returns true on success; on failure logs the reason (error_log) and returns false.
 * $html and $text are the two versions of the body.
 */
function send_mail(string $to, string $subject, string $html, string $text): bool
{
    if (!mail_enabled()) return false;
    $to = mail_clean_header($to);
    if (!valid_email($to)) return false;
    if (MAIL_DRIVER === 'brevo') return send_mail_brevo($to, $subject, $html, $text);
    $from = mail_clean_header(MAIL_FROM !== '' ? MAIL_FROM : MAIL_USER);

    $fp = null;
    try {
        $ctx = stream_context_create(['ssl' => [
            'verify_peer' => MAIL_VERIFY_TLS, 'verify_peer_name' => MAIL_VERIFY_TLS, 'SNI_enabled' => true, 'peer_name' => MAIL_HOST,
        ]]);
        $scheme = MAIL_SECURE === 'ssl' ? 'ssl://' : 'tcp://';
        $fp = @stream_socket_client($scheme . MAIL_HOST . ':' . MAIL_PORT, $errno, $errstr, 15, STREAM_CLIENT_CONNECT, $ctx);
        if (!$fp) throw new RuntimeException("Cannot connect to " . MAIL_HOST . ":" . MAIL_PORT . " ($errstr)");
        stream_set_timeout($fp, 20);

        [$c, $t] = smtp_read($fp);
        if ($c !== 220) throw new RuntimeException('SMTP greeting failed: ' . $t);
        $helo = 'localhost';
        smtp_cmd($fp, "EHLO $helo", [250]);
        if (MAIL_SECURE === 'tls') {
            smtp_cmd($fp, 'STARTTLS', [220]);
            if (!@stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
                throw new RuntimeException('TLS handshake failed (if it is a certificate error on XAMPP, see MAIL_VERIFY_TLS in config.php)');
            }
            smtp_cmd($fp, "EHLO $helo", [250]);
        }
        smtp_cmd($fp, 'AUTH LOGIN', [334]);
        smtp_cmd($fp, base64_encode(MAIL_USER), [334], true);
        smtp_cmd($fp, base64_encode(MAIL_PASS), [235], true);
        smtp_cmd($fp, "MAIL FROM:<$from>", [250]);
        smtp_cmd($fp, "RCPT TO:<$to>", [250, 251]);
        smtp_cmd($fp, 'DATA', [354]);

        $b = 'b' . bin2hex(random_bytes(12));
        $domain = substr(strrchr($from, '@') ?: '@localhost', 1);
        $headers = [
            'Date: ' . date('r'),
            'From: ' . mail_encode_header(MAIL_FROM_NAME) . " <$from>",
            "To: <$to>",
            'Subject: ' . mail_encode_header($subject),
            'Message-ID: <' . bin2hex(random_bytes(12)) . '@' . $domain . '>',
            'MIME-Version: 1.0',
            "Content-Type: multipart/alternative; boundary=\"$b\"",
            'Auto-Submitted: auto-generated',
        ];
        $part = fn(string $type, string $body) =>
            "--$b\r\nContent-Type: $type; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" . chunk_split(base64_encode($body));
        $msg = implode("\r\n", $headers) . "\r\n\r\n" . $part('text/plain', $text) . $part('text/html', $html) . "--$b--\r\n";
        // base64 bodies never start a line with "." so dot-stuffing is not needed
        fwrite($fp, $msg . ".\r\n");
        [$c, $t] = smtp_read($fp);
        if ($c !== 250) throw new RuntimeException('Message rejected: ' . $t);
        @smtp_cmd($fp, 'QUIT', [221]);
        fclose($fp);
        return true;
    } catch (Throwable $e) {
        error_log('inSight mailer: ' . $e->getMessage());
        if (is_resource($fp)) fclose($fp);
        return false;
    }
}

/**
 * One-time code email. $purpose: 'reset' (password reset) or 'otp' (generic verification code).
 */
function send_otp_email(string $to, string $code, string $purpose = 'reset', ?string $name = null): bool
{
    $mins = (int)OTP_TTL_MIN;
    $reset = $purpose === 'reset';
    $subject = $reset ? 'Your inSight password reset code' : 'Your inSight verification code';
    $what = $reset ? 'reset your password' : 'verify your identity';
    $hi = $name ? 'Hi ' . $name . ',' : 'Hi,';
    $h = fn(string $s) => htmlspecialchars($s, ENT_QUOTES | ENT_HTML5, 'UTF-8');

    $text = "$hi\n\nYour inSight code to $what is:\n\n    $code\n\nIt expires in $mins minutes and can be used once.\n"
          . "If you did not ask for this, you can ignore this email. Your password has not been changed.\nNever share this code with anyone.\n";
    $html = '<!doctype html><html><body style="margin:0;background:#f4f5f7;font-family:Arial,Helvetica,sans-serif;color:#1f2937">'
          . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:24px">'
          . '<table role="presentation" width="440" cellpadding="0" cellspacing="0" style="max-width:440px;background:#fff;border-radius:12px;padding:28px">'
          . '<tr><td><h2 style="margin:0 0 12px;font-size:20px">inSight</h2>'
          . '<p style="margin:0 0 16px;font-size:15px">' . $h($hi) . '<br>Use this code to ' . $h($what) . ':</p>'
          . '<p style="margin:0 0 16px;text-align:center;font-size:34px;letter-spacing:8px;font-weight:bold;font-family:Consolas,monospace">' . $h($code) . '</p>'
          . '<p style="margin:0 0 8px;font-size:13px;color:#6b7280">It expires in ' . $mins . ' minutes and works once.</p>'
          . '<p style="margin:0;font-size:13px;color:#6b7280">Didn’t request this? Ignore this email; your password has not been changed. Never share this code.</p>'
          . '</td></tr></table></td></tr></table></body></html>';
    return send_mail($to, $subject, $html, $text);
}
