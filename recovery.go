package vigilia

import (
	"context"
	"errors"
	"time"
)

func (a *Authenticator) ChangePassword(ctx context.Context, current, newPassword string) error {
	p, ok := PrincipalFromContext(ctx)
	if !ok || p.authority != a.tokens {
		return ErrUnauthorized
	}
	if err := a.limit(ctx, "password_change", p.userID); err != nil {
		return err
	}
	if err := a.checkPassword(newPassword); err != nil {
		return err
	}
	var account Account
	err := a.read(ctx, func(tx Reader) error { var err error; account, err = liveAccount(tx, p, a.now()); return err })
	if err != nil {
		return err
	}
	valid, _, err := a.verify(ctx, current, account.PasswordHash)
	if err != nil {
		return err
	}
	if !valid {
		return ErrUnauthorized
	}
	hash, err := a.hash(ctx, newPassword)
	if err != nil {
		return err
	}
	err = a.write(ctx, func(tx Writer) error {
		user, err := liveAccount(tx, p, a.now())
		if err != nil {
			return err
		}
		if user.PasswordHash != account.PasswordHash {
			return ErrUnauthorized
		}
		return a.replacePassword(tx, user, hash)
	})
	if err == nil {
		a.passwordChanged(ctx, account.User)
	}
	return err
}

func (a *Authenticator) replacePassword(tx Writer, account Account, hash string) error {
	return replacePassword(tx, account, hash, a.now())
}

func replacePassword(tx Writer, account Account, hash string, now time.Time) error {
	account.PasswordHash = hash
	if err := tx.UpdateAccount(account); err != nil {
		return err
	}
	if err := tx.RevokeRecoveries(account.ID, now); err != nil {
		return err
	}
	return tx.RevokeSessions(account.ID, now)
}

func (a *Authenticator) passwordChanged(ctx context.Context, user User) {
	if a.hooks.AfterPasswordChange != nil {
		a.hooks.AfterPasswordChange(ctx, user)
	}
	a.revoked(ctx, user.ID, "", "password_change")
}

func (a *Authenticator) RecoveryEnabled() bool { return a.delivery != nil }

func (a *Authenticator) BeginPasswordRecovery(ctx context.Context, identifier string) error {
	if a.delivery == nil {
		return ErrUnavailable
	}
	kind, id, err := a.identifier(identifier)
	if err != nil {
		return nil
	}
	if err = a.limit(ctx, "recovery", id); err != nil {
		return err
	}
	account, err := a.loadAccount(ctx, kind, id)
	if errors.Is(err, ErrNotFound) || err == nil && account.Disabled {
		return nil
	}
	if err != nil {
		return err
	}
	raw, digest, err := newSecret()
	if err != nil {
		return serviceError(err)
	}
	err = a.write(ctx, func(tx Writer) error {
		user, err := tx.Account(account.ID)
		if err != nil {
			return err
		}
		if user.Disabled || user.PasswordHash != account.PasswordHash {
			return ErrUnauthorized
		}
		return tx.PutRecovery(RecoveryRecord{Digest: digest, UserID: account.ID, ExpiresAt: a.now().Add(a.config.RecoveryLifetime)})
	})
	if errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err = a.delivery(ctx, account.User, raw); err != nil {
		a.event(ctx, "recovery_delivery", account.ID, "", "failed")
		return nil
	}
	a.event(ctx, "recovery_delivery", account.ID, "", "success")
	return nil
}

func (a *Authenticator) ResetPassword(ctx context.Context, token, newPassword string) error {
	digest, ok := secretDigest(token)
	if !ok {
		return ErrUnauthorized
	}
	if err := a.limit(ctx, "password_reset", digest); err != nil {
		return err
	}
	if err := a.checkPassword(newPassword); err != nil {
		return err
	}
	err := a.read(ctx, func(tx Reader) error {
		r, e := tx.Recovery(digest)
		if e != nil {
			return e
		}
		if !r.ConsumedAt.IsZero() || !a.now().Before(r.ExpiresAt) {
			return ErrUnauthorized
		}
		return nil
	})
	if errors.Is(err, ErrNotFound) {
		return ErrUnauthorized
	}
	if err != nil {
		return err
	}
	hash, err := a.hash(ctx, newPassword)
	if err != nil {
		return err
	}
	var account Account
	err = a.write(ctx, func(tx Writer) error {
		record, err := tx.Recovery(digest)
		if errors.Is(err, ErrNotFound) {
			return ErrUnauthorized
		}
		if err != nil {
			return err
		}
		if !record.ConsumedAt.IsZero() || !a.now().Before(record.ExpiresAt) {
			return ErrUnauthorized
		}
		account, err = tx.Account(record.UserID)
		if errors.Is(err, ErrNotFound) {
			return ErrUnauthorized
		}
		if err != nil {
			return err
		}
		if account.Disabled {
			return ErrUnauthorized
		}
		return a.replacePassword(tx, account, hash)
	})
	if err == nil {
		a.passwordChanged(ctx, account.User)
	}
	return err
}
