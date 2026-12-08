# inSight: move to Supabase and publish

The app is PHP. Supabase replaces MySQL as the database. PHP needs a host that runs containers,
and the Dockerfile here works on Render, Railway or Fly.io. Below is Render, which has a free tier.

## 1. Supabase (database)
1. supabase.com -> New project (pick the region closest to your users, set a database password, save it).
2. SQL Editor -> New query -> paste `supabase/schema.sql` -> Run. This creates the tables and turns on
   Row Level Security so the public API key cannot read them.
3. Project Settings -> Database -> Connection string -> **Transaction pooler** -> copy the URI.
   Put your password in place of [YOUR-PASSWORD]. This is your `DATABASE_URL`.

## 2. Move your existing data (skip if you have no accounts you want to keep)
On the PC that has XAMPP, with MySQL running:
    C:\xampp\php\php.exe tools\export_mysql_to_supabase.php
This creates `data.sql`. Paste it into Supabase SQL Editor and Run. Delete `data.sql` afterwards.
Your encryption key is the text inside your old `api\secret.key`. You will set it as `APP_KEY` in step 3.
Without that exact key the migrated names, emails, phones and authenticator secrets cannot be read.
Starting fresh instead? Make a new key:  php -r "echo base64_encode(random_bytes(32));"

## 3. Publish on Render
1. Put this folder in a GitHub repository (`.gitignore` already keeps secrets out).
2. render.com -> New -> Web Service -> pick the repo -> Runtime: **Docker**.
3. Environment variables (see `.env.example`): DATABASE_URL, APP_KEY, then after you know your address:
   WEBAUTHN_RP_ID and WEBAUTHN_ORIGIN. Add MAIL_USER/MAIL_PASS and an SMS driver if you want codes sent.
4. Deploy, open the URL, create an account, log in.
Passkeys only work on the final https address. If you add a custom domain later, update WEBAUTHN_RP_ID / WEBAUTHN_ORIGIN.

## Before going live
- Rotate the Gmail app password and the SMS gateway password that were inside the old config.php.
- The "android" SMS gateway at 192.168.x.x cannot be reached from the internet. Use Twilio, Semaphore or sms-gate cloud mode.
- Never set ALLOW_DEMO_CODES on a public site.
- Render's free tier sleeps when idle and restarts clear PHP sessions, so a person mid-login has to start again.
