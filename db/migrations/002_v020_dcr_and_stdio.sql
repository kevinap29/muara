-- Muara v0.2.0 schema migration (PRAGMA user_version 1 -> 2)
-- Executed strictly once by DbFirstSchemaInitializer inside a transaction when user_version < 2.
-- Note: SQLite does not support ALTER TABLE ... ADD COLUMN IF NOT EXISTS.
-- Non-destructive: keeps upstreams.url TEXT NOT NULL (set '' for stdio rows).

-- 1. upstreams: stdio transport metadata and encrypted env secrets (AES-256-GCM)
ALTER TABLE upstreams ADD COLUMN transport_type       TEXT NOT NULL DEFAULT 'streamable_http' CHECK (transport_type IN ('streamable_http', 'stdio'));
ALTER TABLE upstreams ADD COLUMN stdio_command        TEXT NULL;
ALTER TABLE upstreams ADD COLUMN stdio_args_json      TEXT NULL;
ALTER TABLE upstreams ADD COLUMN stdio_working_dir    TEXT NULL;
ALTER TABLE upstreams ADD COLUMN stdio_env_json       TEXT NULL; -- non-secret env vars JSON object only
ALTER TABLE upstreams ADD COLUMN encrypted_env_secret BLOB NULL;
ALTER TABLE upstreams ADD COLUMN env_secret_nonce     BLOB NULL;
ALTER TABLE upstreams ADD COLUMN env_secret_tag       BLOB NULL;

-- 2. oauth_clients: RFC 7591 dynamic client registration metadata
ALTER TABLE oauth_clients ADD COLUMN is_dynamic                 INTEGER NOT NULL DEFAULT 0 CHECK (is_dynamic IN (0, 1));
ALTER TABLE oauth_clients ADD COLUMN token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none' CHECK (token_endpoint_auth_method IN ('none', 'client_secret_post', 'client_secret_basic'));
ALTER TABLE oauth_clients ADD COLUMN expires_utc                TEXT NULL;
ALTER TABLE oauth_clients ADD COLUMN client_ip_hash             TEXT NULL;

-- 3. audit_logs: upstream transport type attribution
ALTER TABLE audit_logs ADD COLUMN transport_type TEXT NULL CHECK (transport_type IS NULL OR transport_type IN ('streamable_http', 'stdio'));

-- 4. Index for active DCR quota checks and retention pruning
CREATE INDEX IF NOT EXISTS ix_oauth_clients_dynamic_exp ON oauth_clients (is_dynamic, expires_utc, revoked_utc);

-- 5. Schema version bump
PRAGMA user_version = 2;
