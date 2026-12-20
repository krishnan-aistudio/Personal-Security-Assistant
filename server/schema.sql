-- CyberShield server schema. Plain SQLite-compatible SQL, used by Cloudflare D1 and by the
-- Node.js server (node:sqlite). It ports to PostgreSQL by swapping INTEGER timestamps for BIGINT.
-- No table stores message text, URLs, e-mail addresses or phone numbers in clear text.

-- Short-lived cache of third-party lookups, keyed by a hash or a domain only.
CREATE TABLE IF NOT EXISTS lookup_cache (
  cache_key   TEXT PRIMARY KEY,
  value       TEXT NOT NULL,
  expires_at  INTEGER NOT NULL
);

-- Fixed-window rate limits per install (or per IP when no install id is sent).
CREATE TABLE IF NOT EXISTS rate_limits (
  bucket        TEXT NOT NULL,
  window_start  INTEGER NOT NULL,
  count         INTEGER NOT NULL,
  PRIMARY KEY (bucket, window_start)
);

-- Community scam-number reports. number_hash = SHA-256 of the normalised number, computed on the phone.
-- reporter_hash = SHA-256 of the random install id, so one install counts once per number.
CREATE TABLE IF NOT EXISTS number_reports (
  number_hash    TEXT NOT NULL,
  reporter_hash  TEXT NOT NULL,
  category       TEXT NOT NULL,
  created_at     INTEGER NOT NULL,
  PRIMARY KEY (number_hash, reporter_hash)
);
CREATE INDEX IF NOT EXISTS idx_number_reports_hash ON number_reports (number_hash);

-- Regional scam alerts published by the operator through the admin API.
CREATE TABLE IF NOT EXISTS scam_alerts (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  region      TEXT NOT NULL,
  title       TEXT NOT NULL,
  body        TEXT NOT NULL,
  severity    TEXT NOT NULL,
  link        TEXT,
  created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scam_alerts_region ON scam_alerts (region, id);

-- End-to-end encrypted backups. The server only sees ciphertext; the key never leaves the phone.
-- backup_id and token_hash are derived from the user's recovery code on the device.
CREATE TABLE IF NOT EXISTS backups (
  backup_id   TEXT PRIMARY KEY,
  token_hash  TEXT NOT NULL,
  ciphertext  TEXT NOT NULL,
  updated_at  INTEGER NOT NULL
);
