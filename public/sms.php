<?php
declare(strict_types=1);
/*
 * inSight - SMS sender for one-time codes.
 *
 * Drivers (pick one with SMS_DRIVER in config.php):
 *   'android'   - YOUR OWN NUMBER. An Android phone with your SIM runs the free "SMS Gateway for Android"
 *                 app (https://sms-gate.app). The code is sent from that phone, so the SMS comes from your number.
 *   'semaphore' - Semaphore.co (Philippine provider, sender name or shared number).
 *   'twilio'    - Twilio (sends from a Twilio number you buy/verify).
 *
 * Leave SMS_DRIVER empty to keep SMS off (the app then falls back to email / demo code).
 */

function sms_enabled(): bool
{
    switch (SMS_DRIVER) {
        case 'android':   return SMS_ANDROID_URL !== '' && SMS_ANDROID_USER !== '' && SMS_ANDROID_PASS !== '';
        case 'semaphore': return SMS_SEMAPHORE_KEY !== '';
        case 'twilio':    return SMS_TWILIO_SID !== '' && SMS_TWILIO_TOKEN !== '' && SMS_TWILIO_FROM !== '';
        default:          return false;
    }
}

/** POST helper. $headers is a list of "Name: value" strings. Returns [httpCode, body]. */
function sms_http_post(string $url, array $headers, string $body, ?string $basicAuth = null): array
{
    if (!function_exists('curl_init')) throw new RuntimeException('PHP curl extension is not enabled (php.ini: extension=curl)');
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $body,
        CURLOPT_HTTPHEADER     => $headers,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 8,
        CURLOPT_TIMEOUT        => 20,
        CURLOPT_SSL_VERIFYPEER => SMS_VERIFY_TLS,
        CURLOPT_SSL_VERIFYHOST => SMS_VERIFY_TLS ? 2 : 0,
    ]);
    if ($basicAuth !== null) curl_setopt($ch, CURLOPT_USERPWD, $basicAuth);
    $resp = curl_exec($ch);
    if ($resp === false) {
        $err = curl_error($ch);
        curl_close($ch);
        throw new RuntimeException('HTTP error: ' . $err);
    }
    $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    return [$code, (string)$resp];
}

/**
 * Send a text message. $to is "+639171234567" (what norm_phone() returns).
 * Returns true on success; on failure logs the reason (error_log) and returns false.
 */
function send_sms(string $to, string $message): bool
{
    if (!sms_enabled()) return false;
    if (!preg_match('/^\+639\d{9}$/', $to)) return false;

    try {
        switch (SMS_DRIVER) {
            case 'android': {
                // SMS Gateway for Android: local server (http://PHONE-IP:8080/message) or cloud
                // (https://api.sms-gate.app/3rdparty/v1/message). Basic auth with the app's username/password.
                $payload = json_encode(['message' => $message, 'phoneNumbers' => [$to]], JSON_UNESCAPED_UNICODE);
                [$code, $resp] = sms_http_post(SMS_ANDROID_URL, ['Content-Type: application/json'], $payload, SMS_ANDROID_USER . ':' . SMS_ANDROID_PASS);
                if ($code < 200 || $code >= 300) throw new RuntimeException("Android gateway returned HTTP $code: " . substr($resp, 0, 300));
                return true;
            }
            case 'semaphore': {
                $payload = http_build_query(array_filter([
                    'apikey'     => SMS_SEMAPHORE_KEY,
                    'number'     => substr($to, 1),                  // 639171234567
                    'message'    => $message,
                    'sendername' => SMS_SEMAPHORE_SENDER ?: null,
                ], fn($v) => $v !== null));
                [$code, $resp] = sms_http_post('https://api.semaphore.co/api/v4/messages', ['Content-Type: application/x-www-form-urlencoded'], $payload);
                if ($code < 200 || $code >= 300) throw new RuntimeException("Semaphore returned HTTP $code: " . substr($resp, 0, 300));
                return true;
            }
            case 'twilio': {
                $payload = http_build_query(['To' => $to, 'From' => SMS_TWILIO_FROM, 'Body' => $message]);
                [$code, $resp] = sms_http_post(
                    'https://api.twilio.com/2010-04-01/Accounts/' . rawurlencode(SMS_TWILIO_SID) . '/Messages.json',
                    ['Content-Type: application/x-www-form-urlencoded'], $payload, SMS_TWILIO_SID . ':' . SMS_TWILIO_TOKEN
                );
                if ($code < 200 || $code >= 300) throw new RuntimeException("Twilio returned HTTP $code: " . substr($resp, 0, 300));
                return true;
            }
        }
        return false;
    } catch (Throwable $e) {
        error_log('inSight sms: ' . $e->getMessage());
        return false;
    }
}

/** One-time code text message. $purpose: 'reset' (password reset) or 'otp' (generic verification). */
function send_otp_sms(string $to, string $code, string $purpose = 'reset'): bool
{
    $mins = (int)OTP_TTL_MIN;
    $what = $purpose === 'reset' ? 'password reset' : 'verification';
    $msg = "inSight: $code is your $what code. It expires in $mins minutes. Never share it with anyone.";
    return send_sms($to, $msg);
}
