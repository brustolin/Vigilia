package vigilia

import (
	"context"
	"errors"
	"time"
)

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func lookupSession(tx Reader, digest string) (RefreshRecord, Session, Account, error) {
	record, err := tx.Refresh(digest)
	if err != nil {
		return RefreshRecord{}, Session{}, Account{}, err
	}
	session, err := tx.Session(record.SessionID)
	if err != nil {
		return RefreshRecord{}, Session{}, Account{}, err
	}
	account, err := tx.Account(session.UserID)
	return record, session, account, err
}

func (a *Authenticator) revokeReplay(ctx context.Context, digest string) error {
	var userID, sessionID string
	err := a.write(ctx, func(tx Writer) error {
		record, s, _, err := lookupSession(tx, digest)
		if err != nil {
			return err
		}
		if record.ConsumedAt.IsZero() {
			return ErrUnauthorized
		}
		userID, sessionID = s.UserID, s.ID
		if s.RevokedAt.IsZero() {
			s.RevokedAt = a.now()
			return tx.PutSession(s)
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if userID != "" {
		a.revoked(ctx, userID, sessionID, "refresh_reuse")
	}
	return ErrUnauthorized
}

func (a *Authenticator) Renew(ctx context.Context, refresh string) (TokenPair, error) {
	digest, ok := secretDigest(refresh)
	if !ok {
		return TokenPair{}, ErrUnauthorized
	}
	if err := a.limit(ctx, "renew", digest); err != nil {
		return TokenPair{}, err
	}
	var record RefreshRecord
	var session Session
	var account Account
	err := a.read(ctx, func(tx Reader) error {
		var err error
		record, session, account, err = lookupSession(tx, digest)
		return err
	})
	if errors.Is(err, ErrNotFound) {
		return TokenPair{}, ErrUnauthorized
	}
	if err != nil {
		return TokenPair{}, err
	}
	if !record.ConsumedAt.IsZero() {
		return TokenPair{}, a.revokeReplay(ctx, digest)
	}
	now := a.now()
	if !session.Active(now) || account.Disabled {
		return TokenPair{}, ErrUnauthorized
	}
	raw, nextDigest, err := newSecret()
	if err != nil {
		return TokenPair{}, serviceError(err)
	}
	prospective := session
	prospective.ExpiresAt = minTime(now.Add(a.config.SessionIdleTimeout), session.AbsoluteExpiresAt)
	pair, err := a.issue(ctx, account.User, prospective, raw, now)
	if err != nil {
		return TokenPair{}, err
	}
	replayed := false
	err = a.write(ctx, func(tx Writer) error {
		replayed = false
		old, current, user, err := lookupSession(tx, digest)
		if errors.Is(err, ErrNotFound) {
			return ErrUnauthorized
		}
		if err != nil {
			return err
		}
		at := a.now()
		if !old.ConsumedAt.IsZero() {
			replayed = true
			if current.RevokedAt.IsZero() {
				current.RevokedAt = at
				return tx.PutSession(current)
			}
			return nil
		}
		if !current.Active(at) || user.Disabled || user.PasswordHash != account.PasswordHash {
			return ErrUnauthorized
		}
		old.ConsumedAt = at
		current.LastUsedAt = at
		current.ExpiresAt = minTime(at.Add(a.config.SessionIdleTimeout), current.AbsoluteExpiresAt)
		if err = tx.PutRefresh(old); err != nil {
			return err
		}
		if err = tx.PutSession(current); err != nil {
			return err
		}
		return tx.PutRefresh(RefreshRecord{Digest: nextDigest, SessionID: current.ID})
	})
	if err != nil {
		return TokenPair{}, err
	}
	if replayed {
		a.revoked(ctx, account.ID, session.ID, "refresh_reuse")
		return TokenPair{}, ErrUnauthorized
	}
	a.event(ctx, "renew", account.ID, session.ID, "success")
	return pair, nil
}

func (a *Authenticator) revoked(ctx context.Context, userID, sessionID, operation string) {
	if a.hooks.OnSessionRevoked != nil {
		a.hooks.OnSessionRevoked(ctx, userID, sessionID)
	}
	a.event(ctx, operation, userID, sessionID, "success")
}

func (a *Authenticator) Logout(ctx context.Context, refresh string) error {
	digest, ok := secretDigest(refresh)
	if !ok {
		return ErrUnauthorized
	}
	var session Session
	err := a.write(ctx, func(tx Writer) error {
		_, s, _, err := lookupSession(tx, digest)
		if errors.Is(err, ErrNotFound) {
			return ErrUnauthorized
		}
		if err != nil {
			return err
		}
		session = s
		if s.RevokedAt.IsZero() {
			s.RevokedAt = a.now()
			return tx.PutSession(s)
		}
		return nil
	})
	if err != nil {
		return err
	}
	a.revoked(ctx, session.UserID, session.ID, "logout")
	return nil
}

func liveAccount(tx Reader, p Principal, now time.Time) (Account, error) {
	session, err := tx.Session(p.sessionID)
	if errors.Is(err, ErrNotFound) {
		return Account{}, ErrUnauthorized
	}
	if err != nil {
		return Account{}, err
	}
	if session.UserID != p.userID || !session.Active(now) {
		return Account{}, ErrUnauthorized
	}
	account, err := tx.Account(p.userID)
	if errors.Is(err, ErrNotFound) {
		return Account{}, ErrUnauthorized
	}
	if err != nil {
		return Account{}, err
	}
	if account.Disabled {
		return Account{}, ErrUnauthorized
	}
	return account, nil
}

func (a *Authenticator) LogoutAll(ctx context.Context) error {
	p, ok := PrincipalFromContext(ctx)
	if !ok || p.authority != a.tokens {
		return ErrUnauthorized
	}
	err := a.write(ctx, func(tx Writer) error {
		if _, err := liveAccount(tx, p, a.now()); err != nil {
			return err
		}
		return tx.RevokeSessions(p.userID, a.now())
	})
	if err == nil {
		a.revoked(ctx, p.userID, "", "logout_all")
	}
	return err
}

func (a *Authenticator) CurrentUser(ctx context.Context) (User, error) {
	p, ok := PrincipalFromContext(ctx)
	if !ok || p.authority != a.tokens {
		return User{}, ErrUnauthorized
	}
	var account Account
	err := a.read(ctx, func(tx Reader) error { var err error; account, err = liveAccount(tx, p, a.now()); return err })
	return account.User, err
}

func (a *Authenticator) ValidateToken(ctx context.Context, raw string) (Principal, error) {
	p, err := a.tokens.validate(raw)
	if err != nil {
		return Principal{}, err
	}
	if a.config.ValidateSessions {
		err = a.validateSession(ctx, p)
		if err != nil {
			return Principal{}, err
		}
	}
	return p, nil
}

func (a *Authenticator) validateSession(ctx context.Context, p Principal) error {
	if p.authority != a.tokens {
		return ErrUnauthorized
	}
	return a.read(ctx, func(tx Reader) error { _, err := liveAccount(tx, p, a.now()); return err })
}

// ValidateSession checks the request principal against the current persistent
// account and session regardless of the default JWT validation mode.
func (a *Authenticator) ValidateSession(ctx context.Context) error {
	p, ok := PrincipalFromContext(ctx)
	if !ok {
		return ErrUnauthorized
	}
	return a.validateSession(ctx, p)
}
