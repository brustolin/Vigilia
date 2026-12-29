CREATE TABLE vigilia_accounts (
    id text PRIMARY KEY,
    email text UNIQUE,
    username text UNIQUE,
    password_hash text NOT NULL,
    disabled boolean NOT NULL DEFAULT false,
    CHECK (email IS NOT NULL OR username IS NOT NULL)
);

CREATE TABLE vigilia_sessions (
    id text PRIMARY KEY,
    user_id text NOT NULL REFERENCES vigilia_accounts(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    last_used_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz
);
CREATE INDEX vigilia_sessions_user_idx ON vigilia_sessions(user_id);
CREATE INDEX vigilia_sessions_expiry_idx ON vigilia_sessions(absolute_expires_at);

CREATE TABLE vigilia_refresh_tokens (
    digest text PRIMARY KEY,
    session_id text NOT NULL REFERENCES vigilia_sessions(id) ON DELETE CASCADE,
    consumed_at timestamptz
);
CREATE INDEX vigilia_refresh_session_idx ON vigilia_refresh_tokens(session_id);

CREATE TABLE vigilia_recovery_tokens (
    digest text PRIMARY KEY,
    user_id text NOT NULL REFERENCES vigilia_accounts(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz
);
CREATE INDEX vigilia_recovery_user_idx ON vigilia_recovery_tokens(user_id);
CREATE INDEX vigilia_recovery_expiry_idx ON vigilia_recovery_tokens(expires_at);

CREATE TABLE vigilia_grants (
    user_id text PRIMARY KEY REFERENCES vigilia_accounts(id) ON DELETE CASCADE,
    roles text[] NOT NULL DEFAULT '{}',
    permissions text[] NOT NULL DEFAULT '{}'
);
CREATE TABLE vigilia_role_permissions (
    role text PRIMARY KEY,
    permissions text[] NOT NULL DEFAULT '{}'
);
