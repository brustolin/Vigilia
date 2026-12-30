// Package postgresql implements Vigilia's storage contracts using pgx.
package postgresql

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/brustolin/vigilia"
	"github.com/brustolin/vigilia/standard"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	pool  *pgxpool.Pool
	owned bool
}

var _ vigilia.Store = (*Store)(nil)

// New uses an existing pool. The caller retains responsibility for closing it.
func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// Open creates a pool owned by the Store.
func Open(ctx context.Context, connectionString string) (*Store, error) {
	pool, err := pgxpool.New(ctx, connectionString)
	if err != nil {
		return nil, err
	}
	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool: pool, owned: true}, nil
}
func (s *Store) Close() {
	if s.owned && s.pool != nil {
		s.pool.Close()
	}
}

//go:embed schema.sql
var migration1 string

// Migrate applies schema versions in a transaction; applications control when
// migrations run. Existing versions are checked by checksum.
func (s *Store) Migrate(ctx context.Context) error {
	if s.pool == nil {
		return fmt.Errorf("postgresql pool required")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(8220462206112)"); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS vgl"); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "CREATE TABLE IF NOT EXISTS vgl.migrations (version int PRIMARY KEY, checksum text NOT NULL)"); err != nil {
		return err
	}
	checksum := fmt.Sprintf("%x", sha256.Sum256([]byte(migration1)))
	var existing string
	err = tx.QueryRow(ctx, "SELECT checksum FROM vgl.migrations WHERE version=1").Scan(&existing)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if _, err = tx.Exec(ctx, migration1); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, "INSERT INTO vgl.migrations VALUES (1,$1)", checksum); err != nil {
			return err
		}
	case err != nil:
		return err
	case existing != checksum:
		return fmt.Errorf("Vigilia migration 1 checksum mismatch")
	}
	return tx.Commit(ctx)
}

// VerifySchema checks the installed migration checksum without modifying the database.
func (s *Store) VerifySchema(ctx context.Context) error {
	if s.pool == nil {
		return fmt.Errorf("postgresql pool required")
	}
	var checksum string
	if err := s.pool.QueryRow(ctx, "SELECT checksum FROM vgl.migrations WHERE version=1").Scan(&checksum); err != nil {
		return fmt.Errorf("verify Vigilia migration 1: %w", err)
	}
	if checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(migration1))) {
		return fmt.Errorf("Vigilia migration 1 checksum mismatch")
	}
	return nil
}

type readOnly struct{ vigilia.Reader }
type repository struct {
	ctx context.Context
	tx  pgx.Tx
}

func (s *Store) Read(ctx context.Context, fn func(vigilia.Reader) error) error {
	if s.pool == nil {
		return vigilia.ErrUnavailable
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if err = fn(readOnly{&repository{ctx: ctx, tx: tx}}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) Write(ctx context.Context, fn func(vigilia.Writer) error) error {
	if s.pool == nil {
		return vigilia.ErrUnavailable
	}
	for attempt := 0; attempt < 5; attempt++ {
		err := s.writeOnce(ctx, fn)
		if !retryable(err) {
			return translate(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 5 * time.Millisecond):
		}
	}
	return vigilia.ErrUnavailable
}
func (s *Store) writeOnce(ctx context.Context, fn func(vigilia.Writer) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if err = fn(&repository{ctx: ctx, tx: tx}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func retryable(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (pg.Code == "40001" || pg.Code == "40P01")
}
func translate(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return vigilia.ErrNotFound
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505":
			return vigilia.ErrConflict
		case "23503":
			return vigilia.ErrNotFound
		}
	}
	return err
}
func nullableTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}
func readTime(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

const accountFields = "id, COALESCE(email,''), COALESCE(username,''), disabled, password_hash"

func scanAccount(row pgx.Row) (standard.Account, error) {
	var a standard.Account
	err := row.Scan(&a.ID, &a.Email, &a.Username, &a.Disabled, &a.PasswordHash)
	return a, translate(err)
}
func (r *repository) Account(id string) (standard.Account, error) {
	return scanAccount(r.tx.QueryRow(r.ctx, "SELECT "+accountFields+" FROM vgl.accounts WHERE id=$1", id))
}
func (r *repository) FindAccount(kind vigilia.LoginMode, value string) (standard.Account, error) {
	switch kind {
	case vigilia.EmailLogin:
		return scanAccount(r.tx.QueryRow(r.ctx, "SELECT "+accountFields+" FROM vgl.accounts WHERE email=$1", value))
	case vigilia.UsernameLogin:
		return scanAccount(r.tx.QueryRow(r.ctx, "SELECT "+accountFields+" FROM vgl.accounts WHERE username=$1", value))
	default:
		return standard.Account{}, vigilia.ErrNotFound
	}
}
func (r *repository) Session(id string) (standard.Session, error) {
	var s standard.Session
	var revoked *time.Time
	err := r.tx.QueryRow(r.ctx, "SELECT id,user_id,created_at,last_used_at,expires_at,absolute_expires_at,revoked_at FROM vgl.sessions WHERE id=$1", id).Scan(
		&s.ID, &s.UserID, &s.CreatedAt, &s.LastUsedAt, &s.ExpiresAt, &s.AbsoluteExpiresAt, &revoked)
	s.RevokedAt = readTime(revoked)
	return s, translate(err)
}
func (r *repository) Refresh(digest string) (standard.RefreshRecord, error) {
	var record standard.RefreshRecord
	var consumed *time.Time
	err := r.tx.QueryRow(r.ctx, "SELECT digest,session_id,consumed_at FROM vgl.refresh_tokens WHERE digest=$1", digest).Scan(&record.Digest, &record.SessionID, &consumed)
	record.ConsumedAt = readTime(consumed)
	return record, translate(err)
}
func (r *repository) Recovery(digest string) (standard.RecoveryRecord, error) {
	var record standard.RecoveryRecord
	var consumed *time.Time
	err := r.tx.QueryRow(r.ctx, "SELECT digest,user_id,expires_at,consumed_at FROM vgl.recovery_tokens WHERE digest=$1", digest).Scan(&record.Digest, &record.UserID, &record.ExpiresAt, &consumed)
	record.ConsumedAt = readTime(consumed)
	return record, translate(err)
}
func names(values []string) []string {
	result := append([]string{}, values...)
	slices.Sort(result)
	return slices.Compact(result)
}
func (r *repository) Grants(id string) (standard.Grants, error) {
	var g standard.Grants
	err := r.tx.QueryRow(r.ctx, `SELECT COALESCE(g.roles,'{}'),COALESCE(g.permissions,'{}')
FROM vgl.accounts a LEFT JOIN vgl.grants g ON g.user_id=a.id WHERE a.id=$1 AND NOT a.disabled`, id).Scan(&g.Roles, &g.Permissions)
	if err != nil {
		return g, translate(err)
	}
	permissions := append([]string{}, g.Permissions...)
	rows, err := r.tx.Query(r.ctx, "SELECT permissions FROM vgl.role_permissions WHERE role=ANY($1)", g.Roles)
	if err != nil {
		return g, err
	}
	defer rows.Close()
	for rows.Next() {
		var p []string
		if err = rows.Scan(&p); err != nil {
			return g, err
		}
		permissions = append(permissions, p...)
	}
	if err = rows.Err(); err != nil {
		return g, err
	}
	return standard.Grants{Roles: names(g.Roles), Permissions: names(permissions)}, nil
}
func (r *repository) InsertAccount(a standard.Account) error {
	_, err := r.tx.Exec(r.ctx, "INSERT INTO vgl.accounts (id,email,username,disabled,password_hash) VALUES ($1,NULLIF($2,''),NULLIF($3,''),$4,$5)", a.ID, a.Email, a.Username, a.Disabled, a.PasswordHash)
	return translate(err)
}
func (r *repository) UpdateAccount(a standard.Account) error {
	tag, err := r.tx.Exec(r.ctx, "UPDATE vgl.accounts SET email=NULLIF($2,''), username=NULLIF($3,''), disabled=$4, password_hash=$5 WHERE id=$1", a.ID, a.Email, a.Username, a.Disabled, a.PasswordHash)
	if err != nil {
		return translate(err)
	}
	if tag.RowsAffected() == 0 {
		return vigilia.ErrNotFound
	}
	return nil
}
func (r *repository) PutSession(s standard.Session) error {
	tag, err := r.tx.Exec(r.ctx, `INSERT INTO vgl.sessions AS existing VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (id) DO UPDATE SET last_used_at=EXCLUDED.last_used_at,expires_at=EXCLUDED.expires_at,revoked_at=EXCLUDED.revoked_at WHERE existing.user_id=EXCLUDED.user_id`,
		s.ID, s.UserID, s.CreatedAt, s.LastUsedAt, s.ExpiresAt, s.AbsoluteExpiresAt, nullableTime(s.RevokedAt))
	if err != nil {
		return translate(err)
	}
	if tag.RowsAffected() == 0 {
		return vigilia.ErrConflict
	}
	return nil
}
func (r *repository) PutRefresh(record standard.RefreshRecord) error {
	tag, err := r.tx.Exec(r.ctx, `INSERT INTO vgl.refresh_tokens AS existing VALUES ($1,$2,$3)
ON CONFLICT (digest) DO UPDATE SET consumed_at=EXCLUDED.consumed_at WHERE existing.session_id=EXCLUDED.session_id`, record.Digest, record.SessionID, nullableTime(record.ConsumedAt))
	if err != nil {
		return translate(err)
	}
	if tag.RowsAffected() == 0 {
		return vigilia.ErrConflict
	}
	return nil
}
func (r *repository) PutRecovery(record standard.RecoveryRecord) error {
	tag, err := r.tx.Exec(r.ctx, `INSERT INTO vgl.recovery_tokens AS existing VALUES ($1,$2,$3,$4)
ON CONFLICT (digest) DO UPDATE SET consumed_at=EXCLUDED.consumed_at WHERE existing.user_id=EXCLUDED.user_id`, record.Digest, record.UserID, record.ExpiresAt, nullableTime(record.ConsumedAt))
	if err != nil {
		return translate(err)
	}
	if tag.RowsAffected() == 0 {
		return vigilia.ErrConflict
	}
	return nil
}
func (r *repository) RevokeSessions(id string, now time.Time) error {
	_, err := r.tx.Exec(r.ctx, "UPDATE vgl.sessions SET revoked_at=$2 WHERE user_id=$1 AND revoked_at IS NULL", id, now)
	return err
}
func (r *repository) RevokeRecoveries(id string, now time.Time) error {
	_, err := r.tx.Exec(r.ctx, "UPDATE vgl.recovery_tokens SET consumed_at=$2 WHERE user_id=$1 AND consumed_at IS NULL", id, now)
	return err
}
func validNames(values []string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			return false
		}
	}
	return true
}
func (r *repository) SetGrants(id string, g standard.Grants) error {
	if !validNames(g.Roles) || !validNames(g.Permissions) {
		return vigilia.ErrInvalidInput
	}
	_, err := r.tx.Exec(r.ctx, `INSERT INTO vgl.grants VALUES ($1,$2,$3)
ON CONFLICT (user_id) DO UPDATE SET roles=EXCLUDED.roles,permissions=EXCLUDED.permissions`, id, names(g.Roles), names(g.Permissions))
	return translate(err)
}
func (r *repository) SetRolePermissions(role string, permissions []string) error {
	if strings.TrimSpace(role) == "" || !validNames(permissions) {
		return vigilia.ErrInvalidInput
	}
	_, err := r.tx.Exec(r.ctx, `INSERT INTO vgl.role_permissions VALUES ($1,$2)
ON CONFLICT (role) DO UPDATE SET permissions=EXCLUDED.permissions`, role, names(permissions))
	return translate(err)
}
func (r *repository) Cleanup(now time.Time) error {
	if _, err := r.tx.Exec(r.ctx, "DELETE FROM vgl.sessions WHERE absolute_expires_at<=$1", now); err != nil {
		return err
	}
	_, err := r.tx.Exec(r.ctx, "DELETE FROM vgl.recovery_tokens WHERE expires_at<=$1", now)
	return err
}
