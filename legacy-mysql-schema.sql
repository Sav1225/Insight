-- inSight database for XAMPP / phpMyAdmin.
-- You do NOT have to run this: the app creates the database and tables by itself the first time you open it.
-- Import it only if you prefer to set things up by hand (phpMyAdmin -> Import).

CREATE DATABASE IF NOT EXISTS `insight` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE `insight`;

CREATE TABLE IF NOT EXISTS users (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  full_name VARCHAR(1000) NOT NULL,          -- encrypted
  email VARCHAR(190) NOT NULL,               -- keyed hash of the email (used to find the account)
  email_enc VARCHAR(1000) NULL,              -- encrypted email (needed to send mail)
  phone VARCHAR(1000) NOT NULL,              -- encrypted
  username VARCHAR(30) NULL,                 -- chosen in Settings
  password_hash VARCHAR(255) NOT NULL,
  question VARCHAR(255) NOT NULL,
  answer_hash VARCHAR(255) NOT NULL,
  totp_secret_enc VARCHAR(255) NULL,
  totp_last_step BIGINT NOT NULL DEFAULT -1,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_users_email (email),
  UNIQUE KEY uq_users_username (username)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS recovery_codes (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id INT UNSIGNED NOT NULL,
  code_hash VARCHAR(255) NOT NULL,
  used_at DATETIME NULL,
  KEY idx_recovery_user (user_id),
  CONSTRAINT fk_recovery_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS users_nomfa (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  full_name VARCHAR(1000) NOT NULL,          -- encrypted
  email VARCHAR(190) NOT NULL,               -- keyed hash of the email
  email_enc VARCHAR(1000) NULL,              -- encrypted email
  phone VARCHAR(1000) NOT NULL,              -- encrypted
  phone_hash CHAR(64) CHARACTER SET ascii NULL,   -- keyed hash of the phone (to find the account)
  username VARCHAR(30) NULL,
  password_hash VARCHAR(255) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_nomfa_email (email),
  UNIQUE KEY uq_nomfa_username (username),
  KEY idx_nomfa_phone (phone_hash)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS passkeys (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id INT UNSIGNED NOT NULL,
  cred_hash CHAR(64) CHARACTER SET ascii NOT NULL,
  cred_id VARCHAR(700) CHARACTER SET ascii NOT NULL,
  public_key TEXT NOT NULL,
  alg INT NOT NULL,
  sign_count BIGINT UNSIGNED NOT NULL DEFAULT 0,
  transports VARCHAR(120) NULL,
  label VARCHAR(80) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_used_at DATETIME NULL,
  UNIQUE KEY uq_passkey_cred (cred_hash),
  KEY idx_passkey_user (user_id),
  CONSTRAINT fk_passkey_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS login_attempts (
  scope VARCHAR(190) NOT NULL PRIMARY KEY,
  fails INT NOT NULL DEFAULT 0,
  strikes INT NOT NULL DEFAULT 0,
  locked_until BIGINT NOT NULL DEFAULT 0
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

