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
	if _, err = tx.Exec(ctx, migrationLockSQL); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, createSchemaSQL); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, createMigrationsSQL); err != nil {
		return err
	}
	checksum := fmt.Sprintf("%x", sha256.Sum256([]byte(migration1)))
	var existing string
	sql, args, err := migrations.selectColumns(migrations.checksum).where(eq(migrations.version, 1)).build()
	if err != nil {
		return err
	}
	err = tx.QueryRow(ctx, sql, args...).Scan(&existing)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if _, err = tx.Exec(ctx, migration1); err != nil {
			return err
		}
		sql, args, err := migrations.insert(migrationValues{
			migrations.version:  1,
			migrations.checksum: checksum,
		}).build()
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, sql, args...); err != nil {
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
	sql, args, err := migrations.selectColumns(migrations.checksum).where(eq(migrations.version, 1)).build()
	if err != nil {
		return err
	}
	if err := s.pool.QueryRow(ctx, sql, args...).Scan(&checksum); err != nil {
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

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}
func readString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
func scanAccount(row pgx.Row) (standard.Account, error) {
	var a standard.Account
	var email, username *string
	err := row.Scan(&a.ID, &email, &username, &a.Disabled, &a.PasswordHash)
	a.Email = readString(email)
	a.Username = readString(username)
	return a, translate(err)
}
func (r *repository) account(predicate expression[accountTag]) (standard.Account, error) {
	sql, args, err := accounts.selectColumns().where(predicate).build()
	if err != nil {
		return standard.Account{}, err
	}
	return scanAccount(r.tx.QueryRow(r.ctx, sql, args...))
}
func (r *repository) Account(id string) (standard.Account, error) {
	return r.account(eq(accounts.id, id))
}
func (r *repository) FindAccount(kind vigilia.LoginMode, value string) (standard.Account, error) {
	switch kind {
	case vigilia.EmailLogin:
		return r.account(eq(accounts.email, value))
	case vigilia.UsernameLogin:
		return r.account(eq(accounts.username, value))
	default:
		return standard.Account{}, vigilia.ErrNotFound
	}
}
func (r *repository) Session(id string) (standard.Session, error) {
	var s standard.Session
	var revoked *time.Time
	sql, args, err := sessions.selectColumns().where(eq(sessions.id, id)).build()
	if err != nil {
		return s, err
	}
	err = r.tx.QueryRow(r.ctx, sql, args...).Scan(
		&s.ID, &s.UserID, &s.CreatedAt, &s.LastUsedAt, &s.ExpiresAt, &s.AbsoluteExpiresAt, &revoked)
	s.RevokedAt = readTime(revoked)
	return s, translate(err)
}
func (r *repository) Refresh(digest string) (standard.RefreshRecord, error) {
	var record standard.RefreshRecord
	var consumed *time.Time
	sql, args, err := refreshTokens.selectColumns().where(eq(refreshTokens.digest, digest)).build()
	if err != nil {
		return record, err
	}
	err = r.tx.QueryRow(r.ctx, sql, args...).Scan(&record.Digest, &record.SessionID, &consumed)
	record.ConsumedAt = readTime(consumed)
	return record, translate(err)
}
func (r *repository) Recovery(digest string) (standard.RecoveryRecord, error) {
	var record standard.RecoveryRecord
	var consumed *time.Time
	sql, args, err := recoveryTokens.selectColumns().where(eq(recoveryTokens.digest, digest)).build()
	if err != nil {
		return record, err
	}
	err = r.tx.QueryRow(r.ctx, sql, args...).Scan(&record.Digest, &record.UserID, &record.ExpiresAt, &consumed)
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
	err := r.tx.QueryRow(r.ctx, grantsSQL, id).Scan(&g.Roles, &g.Permissions)
	if err != nil {
		return g, translate(err)
	}
	permissions := append([]string{}, g.Permissions...)
	sql, args, err := rolePermissions.selectColumns(rolePermissions.permissions).
		where(equalsAny(rolePermissions.role, g.Roles)).build()
	if err != nil {
		return g, err
	}
	rows, err := r.tx.Query(r.ctx, sql, args...)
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
	sql, args, err := accounts.insert(accountValues{
		accounts.id:           a.ID,
		accounts.email:        nullableString(a.Email),
		accounts.username:     nullableString(a.Username),
		accounts.disabled:     a.Disabled,
		accounts.passwordHash: a.PasswordHash,
	}).build()
	if err != nil {
		return err
	}
	_, err = r.tx.Exec(r.ctx, sql, args...)
	return translate(err)
}
func (r *repository) UpdateAccount(a standard.Account) error {
	sql, args, err := accounts.update(accountValues{
		accounts.email:        nullableString(a.Email),
		accounts.username:     nullableString(a.Username),
		accounts.disabled:     a.Disabled,
		accounts.passwordHash: a.PasswordHash,
	}).where(eq(accounts.id, a.ID)).build()
	if err != nil {
		return err
	}
	tag, err := r.tx.Exec(r.ctx, sql, args...)
	if err != nil {
		return translate(err)
	}
	if tag.RowsAffected() == 0 {
		return vigilia.ErrNotFound
	}
	return nil
}
func (r *repository) PutSession(s standard.Session) error {
	tag, err := r.tx.Exec(r.ctx, putSessionSQL,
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
	tag, err := r.tx.Exec(r.ctx, putRefreshSQL, record.Digest, record.SessionID, nullableTime(record.ConsumedAt))
	if err != nil {
		return translate(err)
	}
	if tag.RowsAffected() == 0 {
		return vigilia.ErrConflict
	}
	return nil
}
func (r *repository) PutRecovery(record standard.RecoveryRecord) error {
	tag, err := r.tx.Exec(r.ctx, putRecoverySQL, record.Digest, record.UserID, record.ExpiresAt, nullableTime(record.ConsumedAt))
	if err != nil {
		return translate(err)
	}
	if tag.RowsAffected() == 0 {
		return vigilia.ErrConflict
	}
	return nil
}
func (r *repository) RevokeSessions(id string, now time.Time) error {
	sql, args, err := sessions.update(sessionValues{sessions.revokedAt: now}).
		where(eq(sessions.userID, id), isNull(sessions.revokedAt)).build()
	if err != nil {
		return err
	}
	_, err = r.tx.Exec(r.ctx, sql, args...)
	return err
}
func (r *repository) RevokeRecoveries(id string, now time.Time) error {
	sql, args, err := recoveryTokens.update(recoveryValues{recoveryTokens.consumedAt: now}).
		where(eq(recoveryTokens.userID, id), isNull(recoveryTokens.consumedAt)).build()
	if err != nil {
		return err
	}
	_, err = r.tx.Exec(r.ctx, sql, args...)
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
	_, err := r.tx.Exec(r.ctx, setGrantsSQL, id, names(g.Roles), names(g.Permissions))
	return translate(err)
}
func (r *repository) SetRolePermissions(role string, permissions []string) error {
	if strings.TrimSpace(role) == "" || !validNames(permissions) {
		return vigilia.ErrInvalidInput
	}
	_, err := r.tx.Exec(r.ctx, setRolePermissionsSQL, role, names(permissions))
	return translate(err)
}
func (r *repository) Cleanup(now time.Time) error {
	sql, args, err := sessions.delete().where(lessOrEqual(sessions.absoluteExpiresAt, now)).build()
	if err != nil {
		return err
	}
	if _, err = r.tx.Exec(r.ctx, sql, args...); err != nil {
		return err
	}
	sql, args, err = recoveryTokens.delete().where(lessOrEqual(recoveryTokens.expiresAt, now)).build()
	if err != nil {
		return err
	}
	_, err = r.tx.Exec(r.ctx, sql, args...)
	return err
}
