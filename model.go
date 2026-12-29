// Package vigilia provides JWT authentication, sessions and authorization.
package vigilia

import (
	"context"
	"errors"
	"time"
)

var (
	ErrUnauthorized = errors.New("invalid or expired credentials")
	ErrForbidden    = errors.New("access denied")
	ErrInvalidInput = errors.New("invalid input")
	ErrConflict     = errors.New("account already exists")
	ErrNotFound     = errors.New("record not found")
	ErrUnavailable  = errors.New("authentication service unavailable")
	ErrRateLimited  = errors.New("too many attempts")
)

// User is the safe projection returned by authentication operations.
type User struct {
	ID       string `json:"id"`
	Email    string `json:"email,omitempty"`
	Username string `json:"username,omitempty"`
	Disabled bool   `json:"disabled"`
}

// Account contains only the credential information required by Vigilia.
// Applications can map their own models to this projection.
type Account struct {
	User
	PasswordHash string `json:"-"`
}

type Session struct {
	ID, UserID                                          string
	CreatedAt, LastUsedAt, ExpiresAt, AbsoluteExpiresAt time.Time
	RevokedAt                                           time.Time
}

func (s Session) Active(now time.Time) bool {
	return s.RevokedAt.IsZero() && now.Before(s.ExpiresAt) && now.Before(s.AbsoluteExpiresAt)
}

type RefreshRecord struct {
	Digest, SessionID string
	ConsumedAt        time.Time
}

type RecoveryRecord struct {
	Digest, UserID        string
	ExpiresAt, ConsumedAt time.Time
}

type Grants struct {
	Roles, Permissions []string
}

type LoginMode string

const (
	EmailLogin    LoginMode = "email"
	UsernameLogin LoginMode = "username"
	EitherLogin   LoginMode = "either"
)

// Reader returns ErrNotFound for missing records. Implementations must not
// return mutable references to their persistent state.
type Reader interface {
	Account(id string) (Account, error)
	FindAccount(kind LoginMode, identifier string) (Account, error)
	Session(id string) (Session, error)
	Refresh(digest string) (RefreshRecord, error)
	Recovery(digest string) (RecoveryRecord, error)
	Grants(userID string) (Grants, error)
}

// Writer supports atomic mutations. InsertAccount must enforce identifier and
// ID uniqueness. Put operations update or insert records by their stable key.
type Writer interface {
	Reader
	InsertAccount(Account) error
	UpdateAccount(Account) error
	PutSession(Session) error
	PutRefresh(RefreshRecord) error
	PutRecovery(RecoveryRecord) error
	RevokeSessions(userID string, now time.Time) error
	RevokeRecoveries(userID string, now time.Time) error
	SetGrants(userID string, grants Grants) error
	SetRolePermissions(role string, permissions []string) error
	Cleanup(now time.Time) error
}

// Store runs callbacks within a consistent snapshot or atomic transaction.
// A failed callback must roll back all writes. Write may retry callbacks after
// serialization conflicts; callbacks must not perform external side effects.
type Store interface {
	Read(context.Context, func(Reader) error) error
	Write(context.Context, func(Writer) error) error
}

type RoleProvider interface {
	Grants(context.Context, string) (Grants, error)
}

type ClaimsProvider func(context.Context, User) (map[string]any, error)
type RecoveryDelivery func(context.Context, User, string) error

type PasswordHasher interface {
	Hash(password string) (string, error)
	Verify(password, encoded string) (valid, needsRehash bool, err error)
}

type RateLimiter interface {
	Allow(ctx context.Context, operation, identifier string) (bool, error)
}

type Event struct {
	Operation string
	UserID    string
	SessionID string
	At        time.Time
	Outcome   string
}

type Hooks struct {
	BeforeLogin         func(context.Context, string) error
	BeforeRegister      func(context.Context, User) error
	AfterLogin          func(context.Context, User, Session)
	AfterRegister       func(context.Context, User)
	AfterPasswordChange func(context.Context, User)
	OnSessionRevoked    func(context.Context, string, string)
	Audit               func(context.Context, Event)
}
