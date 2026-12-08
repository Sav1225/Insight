<?php
/*
 * inSight - settings. Everything comes from ENVIRONMENT VARIABLES (set them in your host's dashboard,
 * or in a local .env you export before running). Nothing secret lives in this file, so it is safe to commit.
 * See .env.example in the project root for the full list.
 */
function env(string $name, string $default = ''): string
{
    $v = getenv($name);
    return ($v === false || $v === '') ? $default : $v;
}

/* ---- Database: Supabase Postgres -------------------------------------------------------------
 * DATABASE_URL = the connection string from Supabase -> Project Settings -> Database -> Connection string
 * (use the "Transaction pooler" or "Session pooler" one), e.g.
 *   postgresql://postgres.abcdefgh:YOUR-PASSWORD@aws-0-ap-southeast-1.pooler.supabase.com:6543/postgres
 */
defined('DATABASE_URL') or define('DATABASE_URL', env('DATABASE_URL'));

/* ---- Encryption key -------------------------------------------------------------------------
 * APP_KEY = base64 of 32 random bytes (the content of the old api/secret.key). Names, emails, phones and
 * authenticator secrets in the database are encrypted with it. LOSE IT AND THOSE ROWS CANNOT BE READ.
 * Generate a new one (new installs only):  php -r "echo base64_encode(random_bytes(32)), PHP_EOL;"
 */
defined('APP_KEY') or define('APP_KEY', env('APP_KEY'));

/* ---- Site address (needed for passkeys when the site runs behind a proxy / on a real domain) ---
 * WEBAUTHN_RP_ID  = your domain without https://, e.g. insight.example.com
 * WEBAUTHN_ORIGIN = full origin, e.g. https://insight.example.com
 */
defined('WEBAUTHN_RP_ID')   or define('WEBAUTHN_RP_ID', env('WEBAUTHN_RP_ID'));
defined('WEBAUTHN_ORIGIN')  or define('WEBAUTHN_ORIGIN', env('WEBAUTHN_ORIGIN'));
defined('WEBAUTHN_RP_NAME') or define('WEBAUTHN_RP_NAME', env('WEBAUTHN_RP_NAME', 'inSight'));

/* ---- Behaviour flags --------------------------------------------------------------------------
 * ALLOW_DEMO_CODES=1 : when no email/SMS is configured, the "no MFA" forgot-password page shows the code on
 *                      screen. NEVER turn this on for a public site: anyone could reset anyone's password.
 * LOCALHOST_ONLY=1   : refuse every request that is not from 127.0.0.1 / ::1 (old XAMPP behaviour).
 */
defined('ALLOW_DEMO_CODES') or define('ALLOW_DEMO_CODES', env('ALLOW_DEMO_CODES') === '1');
defined('LOCALHOST_ONLY')   or define('LOCALHOST_ONLY', env('LOCALHOST_ONLY') === '1');

// Name shown inside the authenticator app next to the account email.
defined('TOTP_ISSUER') or define('TOTP_ISSUER', env('TOTP_ISSUER', 'inSight'));

/* ---- Outgoing email (one-time codes / password reset codes) over SMTP ---------------------------
 * Gmail: smtp.gmail.com, 587, tls, and an "App password" as MAIL_PASS (not your normal password).
 * Leave MAIL_USER / MAIL_PASS empty to switch email off.
 */
/* MAIL_DRIVER: 'smtp' (default, your own mailbox) or 'brevo' (HTTPS API, works on hosts that block SMTP ports such as Render's free plan).
 * Brevo: BREVO_API_KEY = API key (brevo.com -> SMTP & API -> API keys); MAIL_FROM = a sender address you verified in Brevo. */
defined('MAIL_DRIVER')     or define('MAIL_DRIVER', strtolower(env('MAIL_DRIVER', 'smtp')));
defined('BREVO_API_KEY')   or define('BREVO_API_KEY', env('BREVO_API_KEY'));
defined('BREVO_API_URL')   or define('BREVO_API_URL', env('BREVO_API_URL', 'https://api.brevo.com/v3/smtp/email'));
defined('MAIL_HOST')       or define('MAIL_HOST', env('MAIL_HOST', 'smtp.gmail.com'));
defined('MAIL_PORT')       or define('MAIL_PORT', (int)env('MAIL_PORT', '587'));
defined('MAIL_SECURE')     or define('MAIL_SECURE', env('MAIL_SECURE', 'tls'));     // 'tls' | 'ssl' | 'none'
defined('MAIL_USER')       or define('MAIL_USER', env('MAIL_USER'));
defined('MAIL_PASS')       or define('MAIL_PASS', env('MAIL_PASS'));
defined('MAIL_FROM')       or define('MAIL_FROM', env('MAIL_FROM', MAIL_USER));
defined('MAIL_FROM_NAME')  or define('MAIL_FROM_NAME', env('MAIL_FROM_NAME', 'inSight'));
defined('MAIL_VERIFY_TLS') or define('MAIL_VERIFY_TLS', env('MAIL_VERIFY_TLS', '1') !== '0');
defined('OTP_TTL_MIN')     or define('OTP_TTL_MIN', 10);

/* ---- Outgoing SMS (one-time codes). SMS_DRIVER: '' (off) | 'semaphore' | 'twilio' | 'android' ------
 * 'android' needs a phone on your own Wi-Fi (a LAN address), so it cannot work from a cloud server.
 * For a public site use 'twilio', 'semaphore', or the sms-gate.app CLOUD mode via 'android'
 * with SMS_ANDROID_URL=https://api.sms-gate.app/3rdparty/v1/message.
 */
defined('SMS_DRIVER')           or define('SMS_DRIVER', env('SMS_DRIVER'));
defined('SMS_ANDROID_URL')      or define('SMS_ANDROID_URL', env('SMS_ANDROID_URL'));
defined('SMS_ANDROID_USER')     or define('SMS_ANDROID_USER', env('SMS_ANDROID_USER'));
defined('SMS_ANDROID_PASS')     or define('SMS_ANDROID_PASS', env('SMS_ANDROID_PASS'));
defined('SMS_SEMAPHORE_KEY')    or define('SMS_SEMAPHORE_KEY', env('SMS_SEMAPHORE_KEY'));
defined('SMS_SEMAPHORE_SENDER') or define('SMS_SEMAPHORE_SENDER', env('SMS_SEMAPHORE_SENDER'));
defined('SMS_TWILIO_SID')       or define('SMS_TWILIO_SID', env('SMS_TWILIO_SID'));
defined('SMS_TWILIO_TOKEN')     or define('SMS_TWILIO_TOKEN', env('SMS_TWILIO_TOKEN'));
defined('SMS_TWILIO_FROM')      or define('SMS_TWILIO_FROM', env('SMS_TWILIO_FROM'));
defined('SMS_VERIFY_TLS')       or define('SMS_VERIFY_TLS', env('SMS_VERIFY_TLS', '1') !== '0');
defined('SMS_MAX_PER_HOUR')     or define('SMS_MAX_PER_HOUR', (int)env('SMS_MAX_PER_HOUR', '5'));
