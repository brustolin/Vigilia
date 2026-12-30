package vigilia

import (
	"context"
	"fmt"
)

// Provisioner performs trusted account management without issuing tokens.
// Callers must authorize access before exposing these operations.
type Provisioner struct {
	config    Config
	store     Store
	passwords PasswordHasher
	work      chan struct{}
}

// NewProvisioner uses the same identity and password rules as New. Token and
// session configuration is unnecessary for administrative provisioning.
func NewProvisioner(config Config, store Store, passwords PasswordHasher) (*Provisioner, error) {
	if store == nil {
		return nil, fmt.Errorf("store is required")
	}
	if err := configureCredentials(&config); err != nil {
		return nil, err
	}
	if passwords == nil {
		passwords = DefaultArgon2id()
	}
	return &Provisioner{config: config, store: store, passwords: passwords, work: make(chan struct{}, config.MaxConcurrentPasswordOperations)}, nil
}

func (p *Provisioner) hash(ctx context.Context, password string) (string, error) {
	if err := validatePassword(p.config, password); err != nil {
		return "", err
	}
	select {
	case p.work <- struct{}{}:
		defer func() { <-p.work }()
	case <-ctx.Done():
		return "", ctx.Err()
	default:
		return "", ErrRateLimited
	}
	hash, err := p.passwords.Hash(password)
	return hash, serviceError(err)
}

// CreateAccount creates credentials and initial grants in one transaction.
func (p *Provisioner) CreateAccount(ctx context.Context, input RegisterInput, grants Grants) (User, error) {
	email, username, err := normalizeUser(input.Email, input.Username, p.config.LoginMode)
	if err != nil {
		return User{}, err
	}
	hash, err := p.hash(ctx, input.Password)
	if err != nil {
		return User{}, err
	}
	id, err := p.config.NewUserID()
	if err != nil {
		return User{}, serviceError(err)
	}
	if id == "" || len(id) > 256 {
		return User{}, ErrInvalidInput
	}
	user := User{ID: id, Email: email, Username: username}
	err = p.store.Write(ctx, func(tx Writer) error {
		if err := tx.InsertAccount(Account{User: user, PasswordHash: hash}); err != nil {
			return err
		}
		return tx.SetGrants(id, grants)
	})
	if err != nil {
		return User{}, serviceError(err)
	}
	return user, nil
}

// ReplacePassword replaces only the password and revokes all sessions and
// recovery tokens atomically. The user's identity and grants are preserved.
func (p *Provisioner) ReplacePassword(ctx context.Context, identifier, password string) (User, error) {
	kind, identifier, err := loginIdentifier(p.config.LoginMode, identifier)
	if err != nil {
		return User{}, err
	}
	hash, err := p.hash(ctx, password)
	if err != nil {
		return User{}, err
	}
	var user User
	err = p.store.Write(ctx, func(tx Writer) error {
		account, err := tx.FindAccount(kind, identifier)
		if err != nil {
			return err
		}
		user = account.User
		return replacePassword(tx, account, hash, p.config.Clock().UTC())
	})
	if err != nil {
		return User{}, serviceError(err)
	}
	return user, nil
}
