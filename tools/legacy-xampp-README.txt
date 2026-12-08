inSight on XAMPP (localhost only)
=================================

SET UP
1. Copy this whole "insight" folder into  C:\xampp\htdocs\
2. Open the XAMPP Control Panel and Start "Apache" and "MySQL".
3. Open  http://localhost/insight/index.html
   The database "insight" and its tables are created automatically the first time
   a page talks to the server. (Optional: schema.sql does the same by hand in phpMyAdmin.)
4. Look at the data any time:  http://localhost/phpmyadmin  ->  database "insight".

Do not open the .html files by double-clicking them (file://). They need the PHP server.

SETTINGS (api/config.php)
- DB_USER "root" and an empty DB_PASS are the XAMPP defaults. If you set a MySQL
  password in phpMyAdmin, put it in DB_PASS.
- The API refuses any request that does not come from 127.0.0.1 / ::1.

WHAT IS STORED IN MYSQL
- users:           name (encrypted), email (keyed hash to find the account + encrypted copy to send mail),
                   phone (encrypted), password hash, security-question answer hash,
                   authenticator secret (AES-256-GCM encrypted), last used authenticator step
- Hashed (one-way, bcrypt over an HMAC that uses api/secret.key): passwords, security answers, recovery codes.
  Encrypted (AES-256-GCM, reversible because the server must read them): name, email, phone, authenticator secret.
  Email and phone cannot be one-way hashes: the server has to send codes to them.
- Older databases are upgraded automatically on the first request: the new columns are added and the existing
  plain-text names / emails / phones are encrypted. Old password hashes keep working and are upgraded at next login.
- login_attempts keys are keyed hashes too, so no email appears in that table.
- recovery_codes:  one row per code, hashed, with used_at once spent
- users_nomfa:     accounts of the "no MFA" demo pages (separate from users, as before)
- passkeys:        one row per passkey: public key only (the private key never leaves the user's device),
                   signature counter, created / last used time
- login_attempts:  wrong-password / wrong-code counters and lockouts
The encryption key is created on first use in api/secret.key. Keep it: without it the stored
authenticator secrets cannot be read. Apache is told not to serve it (api/.htaccess).

HOW THE FLOWS WORK NOW
- Sign up:   server makes the authenticator secret and 5 recovery codes; the account is only
             created after a valid authenticator code is entered.
- Log in:    password -> "Verify your identity" (verify-method.html) -> one of four methods:
               Email code / SMS code / QR Code (a passkey: the browser shows a QR code to scan with the phone that holds it) / Authenticator app.
             Every method ends on dashboard.html; each page has "Use a different verification method" to go back.
             Authenticator codes are checked on the server (each code works once).
             Accounts that have no authenticator yet get a one-time QR setup if they pick the authenticator app.
             Email and SMS codes need MAIL_USER/MAIL_PASS and SMS_DRIVER set in api/config.php (see below);
             otherwise those two options show "not set up on this server yet". Passkey only works for accounts
             that added a passkey. Codes: 6 digits, valid 10 min, one use, resend every 30 s.
- Forgot password (all five options now RESET the password, none of them logs you in):
    Authenticator app / SMS code             -> 6-digit code from the authenticator app
    Passkey                                -> fingerprint / face / PIN prompt (replaces the old QR code option)
    One-time recovery code                 -> checked against the hashed codes, then marked used
    Security question                      -> checked against the hashed answer
  Each ends on reset-password.html, which the server only allows after one of these succeeded.
- No-MFA demo: the email/SMS code is created on the server and shown on screen as "Demo only",
  because localhost cannot send email or text messages.
- Lockouts grow every time: 5 wrong password / code tries = 60 s. When the lock ends, ONE more wrong try
  locks again for 120 s, then 240 s, 480 s ... (doubling, max 1 hour). A correct try (or 1 minute without tries after a lock ended)
  starts over. 3 wrong recovery-code or security-answer tries = 15 min, then 30 min, then 1 hour.
  The page shows a live countdown of the real lock time sent by the server.
- The "Or continue with" Google / Facebook / Gmail buttons were removed from both login pages.

EMAIL (one-time codes / password reset codes)
- api/mailer.php sends mail through YOUR mailbox over SMTP (no extra libraries).
- Open api/config.php and fill in MAIL_USER (your email) and MAIL_PASS.
  Gmail: you need an "App password" (Google account -> Security -> 2-Step Verification -> App passwords),
  NOT your normal password. Host/port are already set for Gmail (smtp.gmail.com, 587, tls).
- With MAIL_USER/MAIL_PASS filled in, the no-MFA "forgot password" code is emailed to the account's email
  (the "SMS" option also emails it, since there is no SMS gateway). Codes last 10 minutes, work once, and
  can be re-requested every 30 seconds. Leave them empty and the old on-screen "Demo only" code is used.
- If sending fails, the reason is in the Apache error log (xampp\apache\logs\error.log, lines "inSight mailer").
  A certificate error on XAMPP: set MAIL_VERIFY_TLS to false (or point openssl.cafile in php.ini to a CA bundle).
- Forgot password (forgot.html) now has an "Email code" option for normal accounts: a 6-digit code is emailed to
  the account (valid 10 min, one use, 5 wrong tries = 60 s lock, resend every 30 s), then reset-password.html.
  This option only works once MAIL_USER/MAIL_PASS are set; otherwise it tells the user to pick another method.
- Do not commit config.php with your app password to git or share it.
- To email a code from elsewhere in the API: send_otp_email($email, $code, 'otp'); or send_mail(...).

SMS (one-time codes by text message, from YOUR number)
- api/sms.php sends the "SMS Code" option of the no-MFA forgot-password page as a real text message.
- Easiest way to use your own number: an Android phone with your SIM as the gateway.
    1. Install "SMS Gateway for Android" (https://sms-gate.app) on that phone, open it and turn on "Local server".
    2. Note the address it shows (e.g. 192.168.1.50:8080) and the username/password it generates.
       Phone and XAMPP PC must be on the same Wi-Fi.
    3. In api/config.php set:  SMS_DRIVER 'android',  SMS_ANDROID_URL 'http://192.168.1.50:8080/message',
       SMS_ANDROID_USER, SMS_ANDROID_PASS.
- Other drivers: 'semaphore' (SMS_SEMAPHORE_KEY) or 'twilio' (SID / token / from number). Those send from the
  provider's number, not yours.
- Needs PHP curl: in xampp\php\php.ini make sure "extension=curl" has no leading semicolon, then restart Apache.
- With SMS_DRIVER empty, the SMS option behaves as before (email if set up, otherwise the on-screen demo code).
- Limits: one code per 30 s, and SMS_MAX_PER_HOUR (default 5) texts per account per hour. Codes last 10 minutes.
- Failures are logged in xampp\apache\logs\error.log with the prefix "inSight sms".
- Send one from elsewhere in the API: send_otp_sms($phone, $code, 'otp'); or send_sms($phone, $text);
- Forgot password (forgot.html, normal accounts): "SMS Code" now texts a 6-digit code to the account's phone (sms-code.html:
  valid 10 min, one use, 5 wrong tries = 60 s lock, resend every 30 s). With SMS_DRIVER empty it falls back to the old
  behaviour (asks for the authenticator-app code on sms.html).
- The login "SMS code" on the MFA login pages is unchanged (authenticator code).

PASSKEYS
- After sign-up (and after the recovery codes are saved) a pop-up asks "Add a passkey? (optional)". Skipping is fine.
- Log in -> "QR Code" and Forgot password -> "Passkey" both open passkey.html (it replaced qr.html). It only works for accounts that added a passkey.
- Open the site as http://localhost/insight/ . Browsers refuse passkeys on http://127.0.0.1 (an IP address).
- Needs a modern browser (Chrome, Edge, Safari, Firefox). Windows Hello, Android, iCloud Keychain, password managers
  and security keys all work. A fingerprint/face/PIN check is required.
- Code: api/webauthn.php (server), passkey.js (browser). Optional settings WEBAUTHN_RP_ID / WEBAUTHN_ORIGIN / WEBAUTHN_RP_NAME
  can be defined in api/config.php; the defaults are fine on localhost.
- The new "passkeys" table is created automatically on the next page load.

SETTINGS PAGE (dashboard -> More -> Settings, or dashboard.html#settings)
- Name + username, email, phone number, password, security question, and one-time backup codes.
- Backup codes are no longer made at sign-up. Generate them in Settings -> Security -> Backup codes: 5 new codes, shown once,
  the old ones are thrown away. Forgot password -> "One-time recovery code" tells the user to do this if none exist.
- Every sensitive change asks for the CURRENT password first (5 wrong tries = lock, like the login).
- A new email / phone is confirmed with a 6-digit code sent to it when MAIL_USER/MAIL_PASS (email) or SMS_DRIVER (phone)
  are set in api/config.php; otherwise the change applies right after the password check.
- Code: api/settings.php (server), settings.js (page). A "username" column is added to users / users_nomfa automatically.
- "No MFA" demo accounts get Name/username, email, phone and password only (no backup codes / security question).

NOTES
- Accounts from the old localStorage version are not carried over (they lived only in the browser).
  Sign up again. Any account in MySQL that has no authenticator secret gets the one-time QR setup.
- landing.html is an empty file in the original project and was left as it was.
