package vigilia

import (
	"context"
	"strings"
)

// Trusted administrative operations. Callers are responsible for authorizing
// the administrator before invoking these methods.
func (a *Authenticator) SetGrants(ctx context.Context, id string, g Grants) error {
	err := a.write(ctx, func(tx Writer) error { return tx.SetGrants(id, g) })
	if err == nil {
		a.event(ctx, "grants_changed", id, "", "success")
	}
	return err
}
func (a *Authenticator) SetRolePermissions(ctx context.Context, role string, permissions []string) error {
	if strings.TrimSpace(role) == "" {
		return ErrInvalidInput
	}
	err := a.write(ctx, func(tx Writer) error { return tx.SetRolePermissions(role, permissions) })
	if err == nil {
		a.event(ctx, "role_permissions_changed", "", "", "success")
	}
	return err
}
func (a *Authenticator) SetDisabled(ctx context.Context, id string, disabled bool) error {
	err := a.write(ctx, func(tx Writer) error {
		account, err := tx.Account(id)
		if err != nil {
			return err
		}
		account.Disabled = disabled
		if err = tx.UpdateAccount(account); err != nil {
			return err
		}
		if disabled {
			if err = tx.RevokeRecoveries(id, a.now()); err != nil {
				return err
			}
			return tx.RevokeSessions(id, a.now())
		}
		return nil
	})
	if err == nil && disabled {
		a.revoked(ctx, id, "", "account_disabled")
	}
	return err
}
func (a *Authenticator) Cleanup(ctx context.Context) error {
	return a.write(ctx, func(tx Writer) error { return tx.Cleanup(a.now()) })
}
