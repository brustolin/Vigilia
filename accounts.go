package vigilia

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"
	"uuid"
)

func normalize(value string) string { return strings.ToLower(strings.TrimSpace(value)) }

func (a *Authenticator) identifier(value string) (LoginMode, string, error) {
	return loginIdentifier(a.config.LoginMode, value)
}

func loginIdentifier(mode LoginMode, value string) (LoginMode, string, error) {
	value = normalize(value)
	if value == "" || len(value) > 320 {
		return "", "", ErrInvalidInput
	}
	kind := mode
	if kind == EitherLogin {
		kind = UsernameLogin
		if strings.Contains(value, "@") {
			kind = EmailLogin
		}
	}
	return kind, value, nil
}

func normalizeUser(email, username string, mode LoginMode) (string, string, error) {
	email, username = normalize(email), normalize(username)
	if email != "" {
		address, err := mail.ParseAddress(email)
		if err != nil || address.Address != email || len(email) > 254 || !strings.Contains(email, "@") {
			return "", "", ErrInvalidInput
		}
	}
	if username != "" && (len(username) > 128 || strings.ContainsAny(username, "@ \t\n\r")) {
		return "", "", ErrInvalidInput
	}
	if (mode == EmailLogin && email == "") || (mode == UsernameLogin && username == "") || (email == "" && username == "") {
		return "", "", ErrInvalidInput
	}
	return email, username, nil
}

func (a *Authenticator) checkPassword(password string) error {
	return validatePassword(a.config, password)
}

func validatePassword(config Config, password string) error {
	if len(password) < config.MinPasswordBytes || len(password) > config.MaxPasswordBytes {
		return ErrInvalidInput
	}
	if config.PasswordPolicy != nil {
		if err := config.PasswordPolicy(password); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
	}
	return nil
}

func (a *Authenticator) acquirePassword(ctx context.Context) error {
	select {
	case a.passwordWork <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	default:
		return ErrRateLimited
	}
}

func (a *Authenticator) hash(ctx context.Context, password string) (string, error) {
	if err := a.acquirePassword(ctx); err != nil {
		return "", err
	}
	defer func() { <-a.passwordWork }()
	encoded, err := a.passwords.Hash(password)
	return encoded, serviceError(err)
}

func (a *Authenticator) verify(ctx context.Context, password, encoded string) (bool, bool, error) {
	if len(password) > a.config.MaxPasswordBytes {
		return false, false, ErrUnauthorized
	}
	if err := a.acquirePassword(ctx); err != nil {
		return false, false, err
	}
	defer func() { <-a.passwordWork }()
	valid, rehash, err := a.passwords.Verify(password, encoded)
	return valid, rehash, serviceError(err)
}

type RegisterInput struct {
	Email    string `json:"email,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password"`
}

type LoginInput struct {
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
}

func (a *Authenticator) Register(ctx context.Context, in RegisterInput) (User, error) {
	email, username, err := normalizeUser(in.Email, in.Username, a.config.LoginMode)
	if err != nil {
		return User{}, err
	}
	if err = a.limit(ctx, "register", email+":"+username); err != nil {
		return User{}, err
	}
	if err = a.checkPassword(in.Password); err != nil {
		return User{}, err
	}
	id, err := a.config.NewUserID()
	if err != nil {
		return User{}, serviceError(err)
	}
	if id == "" || len(id) > 256 {
		return User{}, ErrInvalidInput
	}
	user := User{ID: id, Email: email, Username: username}
	if a.hooks.BeforeRegister != nil {
		if err = a.hooks.BeforeRegister(ctx, user); err != nil {
			return User{}, serviceError(err)
		}
	}
	hash, err := a.hash(ctx, in.Password)
	if err != nil {
		return User{}, err
	}
	err = a.write(ctx, func(tx Writer) error { return tx.InsertAccount(Account{User: user, PasswordHash: hash}) })
	if err != nil {
		return User{}, err
	}
	if a.hooks.AfterRegister != nil {
		a.hooks.AfterRegister(ctx, user)
	}
	a.event(ctx, "register", user.ID, "", "success")
	return user, nil
}

func (a *Authenticator) loadAccount(ctx context.Context, kind LoginMode, id string) (Account, error) {
	var account Account
	err := a.read(ctx, func(tx Reader) error { var err error; account, err = tx.FindAccount(kind, id); return err })
	return account, err
}

func (a *Authenticator) loadGrants(ctx context.Context, id string) (Grants, error) {
	if a.roles != nil {
		g, err := a.roles.Grants(ctx, id)
		if errors.Is(err, ErrNotFound) {
			return Grants{}, ErrUnauthorized
		}
		return g, serviceError(err)
	}
	var grants Grants
	err := a.read(ctx, func(tx Reader) error { var err error; grants, err = tx.Grants(id); return err })
	if errors.Is(err, ErrNotFound) {
		return Grants{}, ErrUnauthorized
	}
	return grants, err
}

func (a *Authenticator) issue(ctx context.Context, user User, session Session, refresh string, now time.Time) (TokenPair, error) {
	claims := map[string]any{}
	if a.claims != nil {
		custom, err := a.claims(ctx, user)
		if err != nil {
			return TokenPair{}, serviceError(err)
		}
		for k, v := range custom {
			claims[k] = v
		}
	}
	if _, exists := claims["permissions"]; !exists {
		grants, err := a.loadGrants(ctx, user.ID)
		if err != nil {
			return TokenPair{}, err
		}
		claims["permissions"] = append([]string{}, grants.Permissions...)
	}
	expires := minTime(now.Add(a.config.Tokens.AccessLifetime), minTime(session.ExpiresAt, session.AbsoluteExpiresAt))
	if expires.Unix() <= now.Unix() {
		return TokenPair{}, ErrUnauthorized
	}
	raw, err := a.tokens.issue(user.ID, session.ID, claims, now, expires)
	if err != nil {
		return TokenPair{}, serviceError(err)
	}
	return TokenPair{AccessToken: raw, RefreshToken: refresh, TokenType: "Bearer", ExpiresIn: expires.Unix() - now.Unix()}, nil
}

func (a *Authenticator) Login(ctx context.Context, in LoginInput) (TokenPair, error) {
	kind, id, err := a.identifier(in.Identifier)
	if err != nil {
		return TokenPair{}, ErrUnauthorized
	}
	if err = a.limit(ctx, "login", id); err != nil {
		return TokenPair{}, err
	}
	if a.hooks.BeforeLogin != nil {
		if err = a.hooks.BeforeLogin(ctx, id); err != nil {
			return TokenPair{}, serviceError(err)
		}
	}
	account, err := a.loadAccount(ctx, kind, id)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return TokenPair{}, err
	}
	found := err == nil
	encoded := a.dummyHash
	if found {
		encoded = account.PasswordHash
	}
	valid, rehash, err := a.verify(ctx, in.Password, encoded)
	if err != nil {
		return TokenPair{}, err
	}
	if !found || !valid || account.Disabled {
		a.event(ctx, "login", "", "", "denied")
		return TokenPair{}, ErrUnauthorized
	}
	hash := account.PasswordHash
	if rehash {
		hash, err = a.hash(ctx, in.Password)
		if err != nil {
			return TokenPair{}, err
		}
	}
	now := a.now()
	absolute := now.Add(a.config.SessionLifetime)
	session := Session{ID: uuid.NewV7().String(), UserID: account.ID, CreatedAt: now, LastUsedAt: now,
		ExpiresAt: minTime(now.Add(a.config.SessionIdleTimeout), absolute), AbsoluteExpiresAt: absolute}
	raw, digest, err := newSecret()
	if err != nil {
		return TokenPair{}, serviceError(err)
	}
	pair, err := a.issue(ctx, account.User, session, raw, now)
	if err != nil {
		return TokenPair{}, err
	}
	err = a.write(ctx, func(tx Writer) error {
		current, err := tx.Account(account.ID)
		if errors.Is(err, ErrNotFound) {
			return ErrUnauthorized
		}
		if err != nil {
			return err
		}
		if current.Disabled || current.PasswordHash != account.PasswordHash {
			return ErrUnauthorized
		}
		if hash != current.PasswordHash {
			current.PasswordHash = hash
			if err = tx.UpdateAccount(current); err != nil {
				return err
			}
		}
		if err = tx.PutSession(session); err != nil {
			return err
		}
		return tx.PutRefresh(RefreshRecord{Digest: digest, SessionID: session.ID})
	})
	if err != nil {
		return TokenPair{}, err
	}
	if a.hooks.AfterLogin != nil {
		a.hooks.AfterLogin(ctx, account.User, session)
	}
	a.event(ctx, "login", account.ID, session.ID, "success")
	return pair, nil
}
