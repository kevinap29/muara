PRAGMA user_version = 1;

CREATE TABLE IF NOT EXISTS upstreams (
    id                      TEXT PRIMARY KEY,
    slug                    TEXT NOT NULL UNIQUE,
    display_name            TEXT NOT NULL,
    url                     TEXT NOT NULL,
    enabled                 INTEGER NOT NULL DEFAULT 1,
    auth_type               TEXT NOT NULL DEFAULT 'none',
    auth_header_name        TEXT NULL,
    encrypted_secret        BLOB NULL,
    secret_nonce            BLOB NULL,
    secret_tag              BLOB NULL,
    tool_prefix_mode        TEXT NOT NULL DEFAULT 'auto',
    discovery_timeout_sec   INTEGER NOT NULL DEFAULT 5,
    call_timeout_sec        INTEGER NOT NULL DEFAULT 60,
    health_state            TEXT NOT NULL DEFAULT 'unknown',
    last_checked_utc        TEXT NULL,
    last_error              TEXT NULL,
    created_utc             TEXT NOT NULL,
    updated_utc             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS profiles (
    id                      TEXT PRIMARY KEY,
    slug                    TEXT NOT NULL UNIQUE,
    display_name            TEXT NOT NULL,
    is_default              INTEGER NOT NULL DEFAULT 0,
    description             TEXT NULL,
    created_utc             TEXT NOT NULL,
    updated_utc             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS profile_upstreams (
    profile_id              TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    upstream_id             TEXT NOT NULL REFERENCES upstreams(id) ON DELETE CASCADE,
    enabled                 INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (profile_id, upstream_id)
);

CREATE TABLE IF NOT EXISTS pats (
    id                      TEXT PRIMARY KEY,
    name                    TEXT NOT NULL,
    token_prefix            TEXT NOT NULL,
    token_hash              TEXT NOT NULL UNIQUE,
    profile_slug            TEXT NULL,
    expires_utc             TEXT NULL,
    revoked_utc             TEXT NULL,
    last_used_utc           TEXT NULL,
    created_utc             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id               TEXT PRIMARY KEY,
    client_name             TEXT NOT NULL,
    client_secret_hash      TEXT NULL,
    redirect_uris_json      TEXT NOT NULL,
    allowed_profile_slug    TEXT NULL,
    created_utc             TEXT NOT NULL,
    revoked_utc             TEXT NULL
);

CREATE TABLE IF NOT EXISTS oauth_auth_codes (
    code_hash               TEXT PRIMARY KEY,
    client_id               TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    redirect_uri            TEXT NOT NULL,
    code_challenge          TEXT NOT NULL,
    code_challenge_method   TEXT NOT NULL DEFAULT 'S256',
    scope                   TEXT NOT NULL,
    profile_slug            TEXT NOT NULL,
    expires_utc             TEXT NOT NULL,
    consumed_utc            TEXT NULL
);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    token_hash              TEXT PRIMARY KEY,
    token_type              TEXT NOT NULL,
    client_id               TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    scope                   TEXT NOT NULL,
    profile_slug            TEXT NOT NULL,
    family_id               TEXT NOT NULL,
    expires_utc             TEXT NOT NULL,
    revoked_utc             TEXT NULL,
    created_utc             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sessions (
    session_hash            TEXT PRIMARY KEY,
    csrf_nonce              TEXT NOT NULL,
    expires_utc             TEXT NOT NULL,
    revoked_utc             TEXT NULL,
    created_utc             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id                      TEXT PRIMARY KEY,
    timestamp_utc           TEXT NOT NULL,
    request_id              TEXT NOT NULL,
    actor_type              TEXT NOT NULL,
    profile_slug            TEXT NULL,
    upstream_slug           TEXT NULL,
    tool_name               TEXT NULL,
    decision                TEXT NOT NULL,
    error_code              TEXT NULL,
    duration_ms             INTEGER NOT NULL DEFAULT 0,
    summary                 TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_audit_logs_ts ON audit_logs (timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS ix_audit_logs_upstream ON audit_logs (upstream_slug, timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS ix_oauth_tokens_family ON oauth_tokens (family_id);
CREATE INDEX IF NOT EXISTS ix_pats_revoked ON pats (revoked_utc, expires_utc);

INSERT OR IGNORE INTO profiles (id, slug, display_name, is_default, description, created_utc, updated_utc)
VALUES ('prof_default', 'default', 'Default Gateway', 1, 'Global default profile mapped to /mcp', datetime('now'), datetime('now'));
