package postgresql

type accountTag struct{}
type sessionTag struct{}
type refreshTag struct{}
type recoveryTag struct{}
type grantTag struct{}
type rolePermissionTag struct{}
type migrationTag struct{}

type accountValues = values[accountTag]
type sessionValues = values[sessionTag]
type recoveryValues = values[recoveryTag]
type migrationValues = values[migrationTag]

type accountTable struct {
	table[accountTag]
	id, email, username, disabled, passwordHash column[accountTag]
}

var accounts = func() accountTable {
	t := accountTable{
		id:           column[accountTag]{"id"},
		email:        column[accountTag]{"email"},
		username:     column[accountTag]{"username"},
		disabled:     column[accountTag]{"disabled"},
		passwordHash: column[accountTag]{"password_hash"},
	}
	t.table = table[accountTag]{"accounts", []column[accountTag]{t.id, t.email, t.username, t.disabled, t.passwordHash}}
	return t
}()

type sessionTable struct {
	table[sessionTag]
	id, userID, createdAt, lastUsedAt, expiresAt, absoluteExpiresAt, revokedAt column[sessionTag]
}

var sessions = func() sessionTable {
	t := sessionTable{
		id:                column[sessionTag]{"id"},
		userID:            column[sessionTag]{"user_id"},
		createdAt:         column[sessionTag]{"created_at"},
		lastUsedAt:        column[sessionTag]{"last_used_at"},
		expiresAt:         column[sessionTag]{"expires_at"},
		absoluteExpiresAt: column[sessionTag]{"absolute_expires_at"},
		revokedAt:         column[sessionTag]{"revoked_at"},
	}
	t.table = table[sessionTag]{"sessions", []column[sessionTag]{t.id, t.userID, t.createdAt, t.lastUsedAt, t.expiresAt, t.absoluteExpiresAt, t.revokedAt}}
	return t
}()

type refreshTable struct {
	table[refreshTag]
	digest, sessionID, consumedAt column[refreshTag]
}

var refreshTokens = func() refreshTable {
	t := refreshTable{
		digest:     column[refreshTag]{"digest"},
		sessionID:  column[refreshTag]{"session_id"},
		consumedAt: column[refreshTag]{"consumed_at"},
	}
	t.table = table[refreshTag]{"refresh_tokens", []column[refreshTag]{t.digest, t.sessionID, t.consumedAt}}
	return t
}()

type recoveryTable struct {
	table[recoveryTag]
	digest, userID, expiresAt, consumedAt column[recoveryTag]
}

var recoveryTokens = func() recoveryTable {
	t := recoveryTable{
		digest:     column[recoveryTag]{"digest"},
		userID:     column[recoveryTag]{"user_id"},
		expiresAt:  column[recoveryTag]{"expires_at"},
		consumedAt: column[recoveryTag]{"consumed_at"},
	}
	t.table = table[recoveryTag]{"recovery_tokens", []column[recoveryTag]{t.digest, t.userID, t.expiresAt, t.consumedAt}}
	return t
}()

type grantTable struct {
	table[grantTag]
	userID, roles, permissions column[grantTag]
}

var grants = func() grantTable {
	t := grantTable{
		userID:      column[grantTag]{"user_id"},
		roles:       column[grantTag]{"roles"},
		permissions: column[grantTag]{"permissions"},
	}
	t.table = table[grantTag]{"grants", []column[grantTag]{t.userID, t.roles, t.permissions}}
	return t
}()

type rolePermissionTable struct {
	table[rolePermissionTag]
	role, permissions column[rolePermissionTag]
}

var rolePermissions = func() rolePermissionTable {
	t := rolePermissionTable{
		role:        column[rolePermissionTag]{"role"},
		permissions: column[rolePermissionTag]{"permissions"},
	}
	t.table = table[rolePermissionTag]{"role_permissions", []column[rolePermissionTag]{t.role, t.permissions}}
	return t
}()

type migrationTable struct {
	table[migrationTag]
	version, checksum column[migrationTag]
}

var migrations = func() migrationTable {
	t := migrationTable{
		version:  column[migrationTag]{"version"},
		checksum: column[migrationTag]{"checksum"},
	}
	t.table = table[migrationTag]{"migrations", []column[migrationTag]{t.version, t.checksum}}
	return t
}()

// Specialized statements are kept here alongside the table definitions.
const (
	migrationLockSQL    = "SELECT pg_advisory_xact_lock(8220462206112)"
	createSchemaSQL     = "CREATE SCHEMA IF NOT EXISTS vgl"
	createMigrationsSQL = "CREATE TABLE IF NOT EXISTS vgl.migrations (version int PRIMARY KEY, checksum text NOT NULL)"

	grantsSQL = `SELECT COALESCE(g.roles,'{}'),COALESCE(g.permissions,'{}')
FROM vgl.accounts a LEFT JOIN vgl.grants g ON g.user_id=a.id WHERE a.id=$1 AND NOT a.disabled`

	putSessionSQL = `INSERT INTO vgl.sessions AS existing VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (id) DO UPDATE SET last_used_at=EXCLUDED.last_used_at,expires_at=EXCLUDED.expires_at,revoked_at=EXCLUDED.revoked_at WHERE existing.user_id=EXCLUDED.user_id`

	putRefreshSQL = `INSERT INTO vgl.refresh_tokens AS existing VALUES ($1,$2,$3)
ON CONFLICT (digest) DO UPDATE SET consumed_at=EXCLUDED.consumed_at WHERE existing.session_id=EXCLUDED.session_id`

	putRecoverySQL = `INSERT INTO vgl.recovery_tokens AS existing VALUES ($1,$2,$3,$4)
ON CONFLICT (digest) DO UPDATE SET consumed_at=EXCLUDED.consumed_at WHERE existing.user_id=EXCLUDED.user_id`

	setGrantsSQL = `INSERT INTO vgl.grants VALUES ($1,$2,$3)
ON CONFLICT (user_id) DO UPDATE SET roles=EXCLUDED.roles,permissions=EXCLUDED.permissions`

	setRolePermissionsSQL = `INSERT INTO vgl.role_permissions VALUES ($1,$2)
ON CONFLICT (role) DO UPDATE SET permissions=EXCLUDED.permissions`
)
