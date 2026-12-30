package vigilia

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"
)

// Config defines token, credential, session and identity rules. Zero values
// select documented defaults, except for the issuer, audience and signing key.
type Config struct {
	Tokens                          TokenConfig
	LoginMode                       LoginMode
	SessionLifetime                 time.Duration
	SessionIdleTimeout              time.Duration
	RecoveryLifetime                time.Duration
	MinPasswordBytes                int
	MaxPasswordBytes                int
	MaxConcurrentPasswordOperations int
	ValidateSessions                bool
	PasswordPolicy                  func(string) error
	NewUserID                       func() (string, error)
	Clock                           func() time.Time
}

// Dependencies supplies the application-owned storage, providers and hooks.
type Dependencies struct {
	Store       Store
	Passwords   PasswordHasher
	Roles       RoleProvider
	Claims      ClaimsProvider
	Delivery    RecoveryDelivery
	RateLimiter RateLimiter
	Hooks       Hooks
}

// Authenticator implements authentication services and authorization policies.
// It is safe to use concurrently when its injected dependencies are safe.
type Authenticator struct {
	config       Config
	store        Store
	passwords    PasswordHasher
	roles        RoleProvider
	claims       ClaimsProvider
	delivery     RecoveryDelivery
	limiter      RateLimiter
	hooks        Hooks
	tokens       *tokenManager
	dummyHash    string
	passwordWork chan struct{}
}

// New validates configuration and prepares the authenticator.
func New(config Config, deps Dependencies) (*Authenticator, error) {
	if deps.Store == nil {
		return nil, fmt.Errorf("store is required")
	}
	if err := configureCredentials(&config); err != nil {
		return nil, err
	}
	if config.Tokens.AccessLifetime == 0 {
		config.Tokens.AccessLifetime = 15 * time.Minute
	}
	if config.Tokens.MaxTokenBytes == 0 {
		config.Tokens.MaxTokenBytes = 8192
	}
	if config.SessionLifetime == 0 {
		config.SessionLifetime = 30 * 24 * time.Hour
	}
	if config.SessionIdleTimeout == 0 {
		config.SessionIdleTimeout = config.SessionLifetime
	}
	if config.RecoveryLifetime == 0 {
		config.RecoveryLifetime = 30 * time.Minute
	}
	if config.SessionLifetime <= 0 || config.SessionIdleTimeout <= 0 || config.RecoveryLifetime <= 0 {
		return nil, fmt.Errorf("invalid authentication configuration")
	}
	tokens, err := newTokenManager(config.Tokens, config.Clock)
	if err != nil {
		return nil, err
	}
	if deps.Passwords == nil {
		deps.Passwords = DefaultArgon2id()
	}
	dummy, err := deps.Passwords.Hash("vigilia dummy credential to balance login")
	if err != nil {
		return nil, fmt.Errorf("initialize password hasher: %w", err)
	}
	if deps.RateLimiter == nil {
		deps.RateLimiter = newRateLimiter(config.Clock)
	}
	a := &Authenticator{config: config, store: deps.Store, passwords: deps.Passwords, roles: deps.Roles, claims: deps.Claims,
		delivery: deps.Delivery, limiter: deps.RateLimiter, hooks: deps.Hooks, tokens: tokens, dummyHash: dummy, passwordWork: make(chan struct{}, config.MaxConcurrentPasswordOperations)}
	return a, nil
}

// Store operations and injected services may return these sentinel errors;
// other failures are kept out of client-facing error messages.
func serviceError(err error) error {
	if err == nil {
		return nil
	}
	for _, sentinel := range []error{ErrUnauthorized, ErrForbidden, ErrInvalidInput, ErrConflict, ErrNotFound, ErrUnavailable, ErrRateLimited} {
		if errors.Is(err, sentinel) {
			return err
		}
	}
	return fmt.Errorf("%w: %v", ErrUnavailable, err)
}

func (a *Authenticator) read(ctx context.Context, f func(Reader) error) error {
	return serviceError(a.store.Read(ctx, f))
}
func (a *Authenticator) write(ctx context.Context, f func(Writer) error) error {
	return serviceError(a.store.Write(ctx, f))
}
func (a *Authenticator) now() time.Time { return a.config.Clock().UTC() }
func (a *Authenticator) event(ctx context.Context, operation, userID, sessionID, outcome string) {
	if a.hooks.Audit != nil {
		a.hooks.Audit(ctx, Event{Operation: operation, UserID: userID, SessionID: sessionID, At: a.now(), Outcome: outcome})
	}
}

func (a *Authenticator) limit(ctx context.Context, op, identifier string) error {
	allowed, err := a.limiter.Allow(ctx, op, identifier)
	if err != nil {
		return serviceError(err)
	}
	if !allowed {
		return ErrRateLimited
	}
	return nil
}

func configureCredentials(config *Config) error {
	if config.NewUserID == nil {
		config.NewUserID = func() (string, error) { return uuid.NewV7().String(), nil }
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	if config.LoginMode == "" {
		config.LoginMode = EitherLogin
	}
	if config.LoginMode != EmailLogin && config.LoginMode != UsernameLogin && config.LoginMode != EitherLogin {
		return fmt.Errorf("invalid login mode")
	}
	if config.MinPasswordBytes == 0 {
		config.MinPasswordBytes = 15
	}
	if config.MaxPasswordBytes == 0 {
		config.MaxPasswordBytes = 1024
	}
	if config.MaxConcurrentPasswordOperations == 0 {
		config.MaxConcurrentPasswordOperations = 4
	}
	if config.MinPasswordBytes < 1 || config.MaxPasswordBytes < config.MinPasswordBytes || config.MaxPasswordBytes > 16384 || config.MaxConcurrentPasswordOperations < 1 || config.MaxConcurrentPasswordOperations > 64 {
		return fmt.Errorf("invalid authentication configuration")
	}
	return nil
}
