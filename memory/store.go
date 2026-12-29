// Package memory provides a concurrency-safe, transactional in-memory store.
package memory

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/brustolin/vigilia"
	"github.com/brustolin/vigilia/standard"
)

type Store struct {
	mu    sync.RWMutex
	state *state
}

type state struct {
	accounts        map[string]standard.Account
	sessions        map[string]standard.Session
	refresh         map[string]standard.RefreshRecord
	recovery        map[string]standard.RecoveryRecord
	grants          map[string]standard.Grants
	rolePermissions map[string][]string
}

func New() *Store {
	return &Store{state: &state{accounts: map[string]standard.Account{}, sessions: map[string]standard.Session{},
		refresh: map[string]standard.RefreshRecord{}, recovery: map[string]standard.RecoveryRecord{},
		grants: map[string]standard.Grants{}, rolePermissions: map[string][]string{}}}
}

var _ vigilia.Store = (*Store)(nil)

type readOnly struct{ vigilia.Reader }

func (s *Store) Read(ctx context.Context, fn func(vigilia.Reader) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(readOnly{s.state})
}

func (s *Store) Write(ctx context.Context, fn func(vigilia.Writer) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	next := s.state.clone()
	if err := fn(next); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.state = next
	return nil
}

func (s *state) clone() *state {
	return &state{accounts: maps.Clone(s.accounts), sessions: maps.Clone(s.sessions), refresh: maps.Clone(s.refresh),
		recovery: maps.Clone(s.recovery), grants: maps.Clone(s.grants), rolePermissions: maps.Clone(s.rolePermissions)}
}

func (s *state) Account(id string) (standard.Account, error) {
	account, ok := s.accounts[id]
	if !ok {
		return account, vigilia.ErrNotFound
	}
	return account, nil
}
func (s *state) FindAccount(kind vigilia.LoginMode, value string) (standard.Account, error) {
	if value == "" {
		return standard.Account{}, vigilia.ErrNotFound
	}
	for _, account := range s.accounts {
		if kind == vigilia.EmailLogin && account.Email == value || kind == vigilia.UsernameLogin && account.Username == value {
			return account, nil
		}
	}
	return standard.Account{}, vigilia.ErrNotFound
}
func (s *state) Session(id string) (standard.Session, error) {
	session, ok := s.sessions[id]
	if !ok {
		return session, vigilia.ErrNotFound
	}
	return session, nil
}
func (s *state) Refresh(digest string) (standard.RefreshRecord, error) {
	record, ok := s.refresh[digest]
	if !ok {
		return record, vigilia.ErrNotFound
	}
	return record, nil
}
func (s *state) Recovery(digest string) (standard.RecoveryRecord, error) {
	record, ok := s.recovery[digest]
	if !ok {
		return record, vigilia.ErrNotFound
	}
	return record, nil
}

func names(values []string) []string {
	result := append([]string{}, values...)
	slices.Sort(result)
	return slices.Compact(result)
}
func (s *state) Grants(id string) (standard.Grants, error) {
	account, err := s.Account(id)
	if err != nil {
		return standard.Grants{}, err
	}
	if account.Disabled {
		return standard.Grants{}, vigilia.ErrNotFound
	}
	g := s.grants[id]
	permissions := append([]string{}, g.Permissions...)
	for _, role := range g.Roles {
		permissions = append(permissions, s.rolePermissions[role]...)
	}
	return standard.Grants{Roles: names(g.Roles), Permissions: names(permissions)}, nil
}
func (s *state) unique(account standard.Account) error {
	for id, other := range s.accounts {
		if id != account.ID && (account.Email != "" && account.Email == other.Email || account.Username != "" && account.Username == other.Username) {
			return vigilia.ErrConflict
		}
	}
	return nil
}
func (s *state) InsertAccount(account standard.Account) error {
	if _, exists := s.accounts[account.ID]; exists {
		return vigilia.ErrConflict
	}
	if err := s.unique(account); err != nil {
		return err
	}
	s.accounts[account.ID] = account
	return nil
}
func (s *state) UpdateAccount(account standard.Account) error {
	if _, err := s.Account(account.ID); err != nil {
		return err
	}
	if err := s.unique(account); err != nil {
		return err
	}
	s.accounts[account.ID] = account
	return nil
}
func (s *state) PutSession(value standard.Session) error {
	if _, err := s.Account(value.UserID); err != nil {
		return err
	}
	if current, exists := s.sessions[value.ID]; exists && current.UserID != value.UserID {
		return vigilia.ErrConflict
	}
	s.sessions[value.ID] = value
	return nil
}
func (s *state) PutRefresh(value standard.RefreshRecord) error {
	if _, err := s.Session(value.SessionID); err != nil {
		return err
	}
	if current, exists := s.refresh[value.Digest]; exists && current.SessionID != value.SessionID {
		return vigilia.ErrConflict
	}
	s.refresh[value.Digest] = value
	return nil
}
func (s *state) PutRecovery(value standard.RecoveryRecord) error {
	if _, err := s.Account(value.UserID); err != nil {
		return err
	}
	if current, exists := s.recovery[value.Digest]; exists && current.UserID != value.UserID {
		return vigilia.ErrConflict
	}
	s.recovery[value.Digest] = value
	return nil
}
func (s *state) RevokeSessions(id string, now time.Time) error {
	for key, session := range s.sessions {
		if session.UserID == id && session.RevokedAt.IsZero() {
			session.RevokedAt = now
			s.sessions[key] = session
		}
	}
	return nil
}
func (s *state) RevokeRecoveries(id string, now time.Time) error {
	for key, recovery := range s.recovery {
		if recovery.UserID == id && recovery.ConsumedAt.IsZero() {
			recovery.ConsumedAt = now
			s.recovery[key] = recovery
		}
	}
	return nil
}
func validNames(values []string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			return false
		}
	}
	return true
}
func (s *state) SetGrants(id string, g standard.Grants) error {
	if _, err := s.Account(id); err != nil {
		return err
	}
	if !validNames(g.Roles) || !validNames(g.Permissions) {
		return vigilia.ErrInvalidInput
	}
	s.grants[id] = standard.Grants{Roles: names(g.Roles), Permissions: names(g.Permissions)}
	return nil
}
func (s *state) SetRolePermissions(role string, permissions []string) error {
	if strings.TrimSpace(role) == "" || !validNames(permissions) {
		return vigilia.ErrInvalidInput
	}
	s.rolePermissions[role] = names(permissions)
	return nil
}
func (s *state) Cleanup(now time.Time) error {
	for key, session := range s.sessions {
		if !now.Before(session.AbsoluteExpiresAt) {
			delete(s.sessions, key)
		}
	}
	for key, record := range s.refresh {
		if _, exists := s.sessions[record.SessionID]; !exists {
			delete(s.refresh, key)
		}
	}
	for key, record := range s.recovery {
		if !now.Before(record.ExpiresAt) {
			delete(s.recovery, key)
		}
	}
	return nil
}
