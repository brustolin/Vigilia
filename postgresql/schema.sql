CREATE TABLE vgl.accounts (
    id text PRIMARY KEY,
    email text UNIQUE,
    username text UNIQUE,
    password_hash text NOT NULL,
    disabled boolean NOT NULL DEFAULT false,
    CHECK (email IS NOT NULL OR username IS NOT NULL)
);

CREATE TABLE vgl.sessions (
    id text PRIMARY KEY,
    user_id text NOT NULL REFERENCES vgl.accounts(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    last_used_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz
);
CREATE INDEX sessions_user_idx ON vgl.sessions(user_id);
CREATE INDEX sessions_expiry_idx ON vgl.sessions(absolute_expires_at);

CREATE TABLE vgl.refresh_tokens (
    digest text PRIMARY KEY,
    session_id text NOT NULL REFERENCES vgl.sessions(id) ON DELETE CASCADE,
    consumed_at timestamptz
);
CREATE INDEX refresh_session_idx ON vgl.refresh_tokens(session_id);

CREATE TABLE vgl.recovery_tokens (
    digest text PRIMARY KEY,
    user_id text NOT NULL REFERENCES vgl.accounts(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz
);
CREATE INDEX recovery_user_idx ON vgl.recovery_tokens(user_id);
CREATE INDEX recovery_expiry_idx ON vgl.recovery_tokens(expires_at);

CREATE TABLE vgl.grants (
    user_id text PRIMARY KEY REFERENCES vgl.accounts(id) ON DELETE CASCADE,
    roles text[] NOT NULL DEFAULT '{}',
    permissions text[] NOT NULL DEFAULT '{}'
);
CREATE TABLE vgl.role_permissions (
    role text PRIMARY KEY,
    permissions text[] NOT NULL DEFAULT '{}'
);
