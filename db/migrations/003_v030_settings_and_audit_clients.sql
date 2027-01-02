-- Muara v0.3.0 schema migration (PRAGMA user_version 2 -> 3)
-- Executed strictly once by DbFirstSchemaInitializer inside a transaction when user_version < 3.
-- Note: SQLite does not support ALTER TABLE ... ADD COLUMN IF NOT EXISTS.
-- Non-destructive and additive: zero table rebuilds.

-- 1. settings: runtime override key/value store (allowlisted keys only; never Host.* or Security.*)
CREATE TABLE IF NOT EXISTS settings (
    key         TEXT PRIMARY KEY,
    value_json  TEXT NOT NULL,
    updated_utc TEXT NOT NULL
);

-- 2. oauth_clients: persist permitted OAuth grant types (RFC 7591 / OAuth 2.1)
-- Default keeps existing v1/v2 clients backward-compatible with authorization_code + refresh_token.
ALTER TABLE oauth_clients ADD COLUMN grant_types_json TEXT NOT NULL DEFAULT '["authorization_code","refresh_token"]';

-- 3. audit_logs: specific OAuth client / PAT actor attribution (snapshot strings so deleted actors remain readable)
ALTER TABLE audit_logs ADD COLUMN client_id  TEXT NULL;
ALTER TABLE audit_logs ADD COLUMN actor_name TEXT NULL;

CREATE INDEX IF NOT EXISTS ix_audit_logs_client_ts ON audit_logs (client_id, timestamp_utc DESC)
    WHERE client_id IS NOT NULL;

-- 4. Schema version bump
PRAGMA user_version = 3;
