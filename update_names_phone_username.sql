-- Paste this in Supabase -> SQL Editor -> New query -> Run. Only needed once, on a database you already created.
-- (A brand-new database just needs supabase/schema.sql, which already includes all of this.)

-- ---------------------------------------------------------------------------------------------
-- UPDATE: separate first / middle / last name, username, and no duplicate full name / phone number.
-- Everything below is safe to run again. If your tables already exist, the ADD COLUMN lines add the new
-- columns to them (the create table statements above skip tables that are already there).
-- ---------------------------------------------------------------------------------------------
alter table public.users       add column if not exists first_name  text;
alter table public.users       add column if not exists middle_name text;
alter table public.users       add column if not exists last_name   text;
alter table public.users       add column if not exists name_hash   char(64);
alter table public.users       add column if not exists phone_hash  char(64);
alter table public.users       add column if not exists username    varchar(30);

alter table public.users_nomfa add column if not exists first_name  text;
alter table public.users_nomfa add column if not exists middle_name text;
alter table public.users_nomfa add column if not exists last_name   text;
alter table public.users_nomfa add column if not exists name_hash   char(64);
alter table public.users_nomfa add column if not exists phone_hash  char(64);
alter table public.users_nomfa add column if not exists username    varchar(30);

-- One account per full name and per phone number. "Partial" (where ... is not null) so old rows that do not
-- have a hash yet do not collide; run tools/backfill_hashes.php once to fill them in.
create unique index if not exists uq_users_name_hash   on public.users(name_hash)        where name_hash  is not null;
create unique index if not exists uq_users_phone_hash  on public.users(phone_hash)       where phone_hash is not null;
create unique index if not exists uq_nomfa_name_hash   on public.users_nomfa(name_hash)  where name_hash  is not null;
create unique index if not exists uq_nomfa_phone_hash  on public.users_nomfa(phone_hash) where phone_hash is not null;

-- Usernames: the unique constraints already exist (uq_users_username / uq_nomfa_username). This also makes sure
-- the same username cannot be taken twice with different upper/lower case.
create unique index if not exists uq_users_username_lower on public.users(lower(username))       where username is not null;
create unique index if not exists uq_nomfa_username_lower on public.users_nomfa(lower(username)) where username is not null;

