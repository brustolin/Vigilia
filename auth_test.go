package vigilia_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brustolin/vigilia"
	"github.com/brustolin/vigilia/memory"
	"github.com/brustolin/vigilia/postgresql"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const password = "a sufficiently long initial password"
const changed = "a completely different secure password"
const resetPassword = "a third different secure passphrase"

type allowAll struct{}

func (allowAll) Allow(context.Context, string, string) (bool, error) { return true, nil }

type testClock struct{ seconds atomic.Int64 }

func newClock() *testClock                   { c := &testClock{}; c.seconds.Store(1790000000); return c }
func (c *testClock) Now() time.Time          { return time.Unix(c.seconds.Load(), 0) }
func (c *testClock) Advance(d time.Duration) { c.seconds.Add(int64(d / time.Second)) }

func configuration(clock *testClock) vigilia.Config {
	return vigilia.Config{Clock: clock.Now, Tokens: vigilia.TokenConfig{Issuer: "test-issuer", Audience: "test-api",
		SigningKey: vigilia.SigningKey{ID: "old", Algorithm: "HS256", Key: bytes.Repeat([]byte{42}, 32)}}}
}
func dependencies(store vigilia.Store) vigilia.Dependencies {
	return vigilia.Dependencies{Store: store, Passwords: vigilia.Argon2id{Memory: 128, Iterations: 1, Parallelism: 1}, RateLimiter: allowAll{},
		Claims: func(context.Context, vigilia.User) (map[string]any, error) {
			return map[string]any{"email_verified": true, "level": 2}, nil
		}}
}
func must[T any](t *testing.T, value T, err error) T {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func expect(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got %v, want %v", err, target)
	}
}

func register(t *testing.T, a *vigilia.Authenticator, identifier string) vigilia.User {
	t.Helper()
	user, err := a.Register(context.Background(), vigilia.RegisterInput{Email: identifier + "@example.test", Username: identifier, Password: password})
	return must(t, user, err)
}
func login(t *testing.T, a *vigilia.Authenticator, id, pass string) vigilia.TokenPair {
	t.Helper()
	pair, err := a.Login(context.Background(), vigilia.LoginInput{Identifier: id, Password: pass})
	return must(t, pair, err)
}
func principal(t *testing.T, a *vigilia.Authenticator, token string) context.Context {
	t.Helper()
	p, err := a.ValidateToken(context.Background(), token)
	return vigilia.WithPrincipal(context.Background(), must(t, p, err))
}
func TestMemoryContract(t *testing.T) { storeContract(t, memory.New()) }
func TestPostgreSQLContract(t *testing.T) {
	dsn := os.Getenv("VIGILIA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set VIGILIA_TEST_DATABASE_URL for PostgreSQL integration tests")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	database := fmt.Sprintf("vigilia_test_%d", time.Now().UnixNano())
	_, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{database}.Sanitize())
	check(t, err)
	defer func() {
		_, err := admin.Exec(ctx, "DROP DATABASE "+pgx.Identifier{database}.Sanitize())
		if err != nil {
			t.Error(err)
		}
	}()
	config, err := pgxpool.ParseConfig(dsn)
	check(t, err)
	config.ConnConfig.Database = database
	config.ConnConfig.RuntimeParams["search_path"] = "public"
	pool, err := pgxpool.NewWithConfig(ctx, config)
	check(t, err)
	defer pool.Close()
	store := postgresql.New(pool)
	if err := store.VerifySchema(ctx); err == nil {
		t.Fatal("verification created or accepted missing schema")
	}
	var schemaExists bool
	check(t, pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='vgl')").Scan(&schemaExists))
	if schemaExists {
		t.Fatal("verification created the vgl schema")
	}
	check(t, store.Migrate(ctx))
	check(t, store.Migrate(ctx))
	check(t, store.VerifySchema(ctx))
	var tables []string
	check(t, pool.QueryRow(ctx, "SELECT array_agg(tablename::text ORDER BY tablename) FROM pg_tables WHERE schemaname='vgl'").Scan(&tables))
	wantTables := []string{"accounts", "grants", "migrations", "recovery_tokens", "refresh_tokens", "role_permissions", "sessions"}
	if !slices.Equal(tables, wantTables) {
		t.Fatalf("got tables %v, want %v", tables, wantTables)
	}
	var searchPath string
	check(t, pool.QueryRow(ctx, "SHOW search_path").Scan(&searchPath))
	if searchPath != "public" {
		t.Fatalf("store changed search path to %q", searchPath)
	}
	var checksum string
	check(t, pool.QueryRow(ctx, "SELECT checksum FROM vgl.migrations WHERE version=1").Scan(&checksum))
	if _, err := pool.Exec(ctx, "UPDATE vgl.migrations SET checksum='invalid' WHERE version=1"); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifySchema(ctx); err == nil {
		t.Fatal("accepted mismatched schema checksum")
	}
	if err := store.Migrate(ctx); err == nil {
		t.Fatal("migration accepted mismatched schema checksum")
	}
	if _, err := pool.Exec(ctx, "DELETE FROM vgl.migrations WHERE version=1"); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifySchema(ctx); err == nil {
		t.Fatal("accepted missing version")
	}
	_, err = pool.Exec(ctx, "INSERT INTO vgl.migrations VALUES (1,$1)", checksum)
	check(t, err)
	check(t, store.VerifySchema(ctx))
	store.Close()
	check(t, pool.Ping(ctx))
	storeContract(t, store)
}

func storeContract(t *testing.T, store vigilia.Store) {
	t.Run("provisioning", func(t *testing.T) { provisioningContract(t, store) })
	ctx := context.Background()
	clock := newClock()
	config := configuration(clock)
	deps := dependencies(store)
	var recovery string
	deps.Delivery = func(_ context.Context, _ vigilia.User, token string) error { recovery = token; return nil }
	a, err := vigilia.New(config, deps)
	check(t, err)
	user := register(t, a, "alice")
	_, err = a.Register(ctx, vigilia.RegisterInput{Email: "ALICE@example.test", Password: password})
	expect(t, err, vigilia.ErrConflict)
	_, err = a.Login(ctx, vigilia.LoginInput{Identifier: "missing", Password: password})
	expect(t, err, vigilia.ErrUnauthorized)
	_, err = a.Login(ctx, vigilia.LoginInput{Identifier: "alice", Password: "wrong"})
	expect(t, err, vigilia.ErrUnauthorized)

	check(t, a.SetRolePermissions(ctx, "admin", []string{"read"}))
	check(t, a.SetGrants(ctx, user.ID, vigilia.Grants{Roles: []string{"admin"}, Permissions: []string{"write"}}))
	pair := login(t, a, "ALICE@EXAMPLE.TEST", password)
	authCtx := principal(t, a, pair.AccessToken)
	p, ok := vigilia.PrincipalFromContext(authCtx)
	if !ok || p.UserID() != user.ID || p.SessionID() == "" {
		t.Fatalf("bad principal: %v", p)
	}
	check(t, a.ValidateClaims(authCtx, vigilia.HasClaim("email_verified"), vigilia.ClaimEquals("email_verified", true), vigilia.ClaimEquals("level", 2)))
	check(t, a.ValidateRoles(authCtx, "admin"))
	check(t, a.ValidatePermissions(authCtx, "read", "write"))
	check(t, a.ValidateLivePermissions(authCtx, "read", "write"))
	check(t, a.Authorize(authCtx, vigilia.All(vigilia.ClaimEquals("email_verified", true), vigilia.Any(vigilia.HasRole("admin"), vigilia.HasPermission("other")))))
	expect(t, a.Authorize(authCtx, vigilia.All()), vigilia.ErrForbidden)
	expect(t, a.Authorize(ctx, vigilia.HasRole("admin")), vigilia.ErrUnauthorized)
	claims := p.Claims()
	claims["email_verified"] = false
	check(t, a.ValidateClaims(authCtx, vigilia.ClaimEquals("email_verified", true)))
	check(t, a.SetGrants(ctx, user.ID, vigilia.Grants{}))
	// The first request retains its grants; a new request observes removal.
	check(t, a.ValidateRoles(authCtx, "admin"))
	fresh := principal(t, a, pair.AccessToken)
	expect(t, a.ValidateRoles(fresh, "admin"), vigilia.ErrForbidden)
	expect(t, a.ValidateLivePermissions(fresh, "read"), vigilia.ErrForbidden)
	check(t, a.ValidatePermissions(fresh, "read"))
	check(t, store.Read(ctx, func(r vigilia.Reader) error {
		_, err := r.Refresh(pair.RefreshToken)
		expect(t, err, vigilia.ErrNotFound)
		ac, err := r.Account(user.ID)
		if err != nil {
			return err
		}
		if ac.PasswordHash == password || ac.PasswordHash == "" {
			t.Fatal("plaintext or missing password hash")
		}
		return nil
	}))

	// Two renewals may race, but only one rotates; replay commits revocation.
	start := make(chan struct{})
	type renewal struct {
		pair vigilia.TokenPair
		err  error
	}
	results := make(chan renewal, 2)
	for range 2 {
		go func() { <-start; next, e := a.Renew(ctx, pair.RefreshToken); results <- renewal{next, e} }()
	}
	close(start)
	var success vigilia.TokenPair
	var count int
	for range 2 {
		result := <-results
		if result.err == nil {
			success = result.pair
			count++
		} else {
			expect(t, result.err, vigilia.ErrUnauthorized)
		}
	}
	if count != 1 || success.RefreshToken == pair.RefreshToken {
		t.Fatalf("bad refresh results: successes=%d", count)
	}
	_, err = a.Renew(ctx, success.RefreshToken)
	expect(t, err, vigilia.ErrUnauthorized)
	// The revoked access token remains valid only in stateless mode.
	_, err = a.ValidateToken(ctx, success.AccessToken)
	check(t, err)
	config.ValidateSessions = true
	live, err := vigilia.New(config, deps)
	check(t, err)
	_, err = live.ValidateToken(ctx, success.AccessToken)
	expect(t, err, vigilia.ErrUnauthorized)

	pair = login(t, a, "alice", password)
	check(t, a.Logout(ctx, pair.RefreshToken))
	_, err = a.Renew(ctx, pair.RefreshToken)
	expect(t, err, vigilia.ErrUnauthorized)
	pair = login(t, a, "alice", password)
	other := login(t, a, "alice", password)
	check(t, a.LogoutAll(principal(t, a, pair.AccessToken)))
	_, err = a.Renew(ctx, other.RefreshToken)
	expect(t, err, vigilia.ErrUnauthorized)

	pair = login(t, a, "alice", password)
	check(t, a.ChangePassword(principal(t, a, pair.AccessToken), password, changed))
	_, err = a.Renew(ctx, pair.RefreshToken)
	expect(t, err, vigilia.ErrUnauthorized)
	_, err = a.Login(ctx, vigilia.LoginInput{Identifier: "alice", Password: password})
	expect(t, err, vigilia.ErrUnauthorized)
	pair = login(t, a, "alice", changed)
	check(t, a.BeginPasswordRecovery(ctx, "unknown"))
	if recovery != "" {
		t.Fatal("unknown recovery sent")
	}
	check(t, a.BeginPasswordRecovery(ctx, "alice@example.test"))
	if recovery == "" {
		t.Fatal("missing reset delivery")
	}
	check(t, store.Read(ctx, func(r vigilia.Reader) error {
		_, err := r.Recovery(recovery)
		expect(t, err, vigilia.ErrNotFound)
		return nil
	}))
	check(t, a.ResetPassword(ctx, recovery, resetPassword))
	expect(t, a.ResetPassword(ctx, recovery, changed), vigilia.ErrUnauthorized)
	_, err = a.Renew(ctx, pair.RefreshToken)
	expect(t, err, vigilia.ErrUnauthorized)
	pair = login(t, a, "alice", resetPassword)
	check(t, a.SetDisabled(ctx, user.ID, true))
	expect(t, a.ValidateRoles(principal(t, a, pair.AccessToken), "admin"), vigilia.ErrUnauthorized)
	expect(t, a.ValidateSession(principal(t, a, pair.AccessToken)), vigilia.ErrUnauthorized)
	_, err = a.Renew(ctx, pair.RefreshToken)
	expect(t, err, vigilia.ErrUnauthorized)
	_, err = a.Login(ctx, vigilia.LoginInput{Identifier: "alice", Password: resetPassword})
	expect(t, err, vigilia.ErrUnauthorized)
	check(t, a.SetDisabled(ctx, user.ID, false))
	pair = login(t, a, "alice", resetPassword)
	clock.Advance(16 * time.Minute)
	_, err = a.ValidateToken(ctx, pair.AccessToken)
	expect(t, err, vigilia.ErrUnauthorized)
	_, err = a.Renew(ctx, pair.RefreshToken)
	check(t, err)
	clock.Advance(31 * 24 * time.Hour)
	check(t, a.Cleanup(ctx))
	_, err = a.Renew(ctx, pair.RefreshToken)
	expect(t, err, vigilia.ErrUnauthorized)

	// A reset and a competing login must never leave an old-password
	// session renewable. A concurrent reset can only consume its token once.
	racingUser := register(t, a, "racing")
	check(t, a.BeginPasswordRecovery(ctx, racingUser.Username))
	racingToken := recovery
	start = make(chan struct{})
	resetResults := make(chan error, 2)
	for range 2 {
		go func() { <-start; resetResults <- a.ResetPassword(ctx, racingToken, changed) }()
	}
	loginResults := make(chan renewal, 1)
	go func() {
		<-start
		pair, err := a.Login(ctx, vigilia.LoginInput{Identifier: racingUser.Username, Password: password})
		loginResults <- renewal{pair, err}
	}()
	close(start)
	count = 0
	for range 2 {
		if err := <-resetResults; err == nil {
			count++
		} else {
			expect(t, err, vigilia.ErrUnauthorized)
		}
	}
	if count != 1 {
		t.Fatalf("expected one successful reset, got %d", count)
	}
	oldLogin := <-loginResults
	if oldLogin.err == nil {
		_, err := a.Renew(ctx, oldLogin.pair.RefreshToken)
		expect(t, err, vigilia.ErrUnauthorized)
	} else {
		expect(t, oldLogin.err, vigilia.ErrUnauthorized)
	}
	login(t, a, racingUser.Username, changed)

	rollback := errors.New("rollback")
	err = store.Write(ctx, func(w vigilia.Writer) error {
		if err := w.InsertAccount(vigilia.Account{User: vigilia.User{ID: "rollback", Email: "rollback@example.test"}, PasswordHash: "hash"}); err != nil {
			return err
		}
		return rollback
	})
	expect(t, err, rollback)
	check(t, store.Read(ctx, func(r vigilia.Reader) error {
		_, err := r.Account("rollback")
		expect(t, err, vigilia.ErrNotFound)
		return nil
	}))
}

func TestJWTValidationAndRotation(t *testing.T) {
	ctx := context.Background()
	clock := newClock()
	store := memory.New()
	conf := configuration(clock)
	deps := dependencies(store)
	a, err := vigilia.New(conf, deps)
	check(t, err)
	register(t, a, "jwt")
	pair := login(t, a, "jwt", password)
	_, err = a.ValidateToken(ctx, pair.AccessToken)
	check(t, err)
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	old := conf.Tokens.SigningKey
	conf.Tokens.SigningKey = vigilia.SigningKey{ID: "new", Algorithm: "EdDSA", Key: private}
	conf.Tokens.VerificationKeys = []vigilia.SigningKey{old}
	rotated, err := vigilia.New(conf, deps)
	check(t, err)
	_, err = rotated.ValidateToken(ctx, pair.AccessToken)
	check(t, err)
	next := login(t, rotated, "jwt", password)
	_, err = rotated.ValidateToken(ctx, next.AccessToken)
	check(t, err)
	_, err = a.ValidateToken(ctx, next.AccessToken)
	expect(t, err, vigilia.ErrUnauthorized)
	conf.Tokens.SigningKey = vigilia.SigningKey{ID: "newer", Algorithm: "HS256", Key: bytes.Repeat([]byte{91}, 32)}
	conf.Tokens.VerificationKeys = []vigilia.SigningKey{{ID: "new", Algorithm: "EdDSA", Key: pub}}
	verifier, err := vigilia.New(conf, deps)
	check(t, err)
	_, err = verifier.ValidateToken(ctx, next.AccessToken)
	check(t, err)

	mutations := []struct {
		name   string
		change func(jwt.MapClaims, *jwt.Token)
	}{
		{"issuer", func(c jwt.MapClaims, _ *jwt.Token) { c["iss"] = "wrong" }},
		{"audience", func(c jwt.MapClaims, _ *jwt.Token) { c["aud"] = "wrong" }},
		{"expiry", func(c jwt.MapClaims, _ *jwt.Token) { delete(c, "exp") }},
		{"issued-at", func(c jwt.MapClaims, _ *jwt.Token) { delete(c, "iat") }},
		{"subject", func(c jwt.MapClaims, _ *jwt.Token) { delete(c, "sub") }},
		{"not-before", func(c jwt.MapClaims, _ *jwt.Token) { c["nbf"] = clock.Now().Add(time.Hour).Unix() }},
		{"type", func(_ jwt.MapClaims, t *jwt.Token) { t.Header["typ"] = "JWT" }},
		{"use", func(c jwt.MapClaims, _ *jwt.Token) { c["token_use"] = "refresh" }},
		{"key id", func(_ jwt.MapClaims, t *jwt.Token) { t.Header["kid"] = "wrong" }},
	}
	for _, test := range mutations {
		t.Run(test.name, func(t *testing.T) {
			c := jwt.MapClaims{"iss": "test-issuer", "aud": "test-api", "sub": "user", "sid": "session", "jti": "token", "iat": clock.Now().Unix(), "exp": clock.Now().Add(time.Minute).Unix(), "token_use": "access"}
			token := jwt.NewWithClaims(jwt.SigningMethodHS256, c)
			token.Header["typ"] = "at+jwt"
			token.Header["kid"] = "old"
			test.change(c, token)
			raw, err := token.SignedString(old.Key)
			check(t, err)
			_, err = a.ValidateToken(ctx, raw)
			expect(t, err, vigilia.ErrUnauthorized)
		})
	}
	claims := jwt.MapClaims{"iss": "test-issuer", "aud": "test-api", "sub": "user", "sid": "session", "jti": "token", "iat": clock.Now().Unix(), "exp": clock.Now().Add(time.Minute).Unix(), "token_use": "access"}
	for _, method := range []jwt.SigningMethod{jwt.SigningMethodHS256, jwt.SigningMethodHS512} {
		token := jwt.NewWithClaims(method, claims)
		token.Header["typ"] = "at+jwt"
		token.Header["kid"] = "old"
		key := old.Key
		if method.Alg() == "HS256" {
			key = bytes.Repeat([]byte{99}, 32)
		}
		raw, err := token.SignedString(key)
		check(t, err)
		_, err = a.ValidateToken(ctx, raw)
		expect(t, err, vigilia.ErrUnauthorized)
	}
	// A verified principal cannot be repurposed for a different authenticator.
	expect(t, rotated.Authorize(principal(t, a, pair.AccessToken), vigilia.ClaimEquals("email_verified", true)), vigilia.ErrUnauthorized)
}

func TestArgon2id(t *testing.T) {
	hasher := vigilia.DefaultArgon2id()
	hash, err := hasher.Hash(password)
	check(t, err)
	other, err := hasher.Hash(password)
	check(t, err)
	if other == hash {
		t.Fatal("salt was reused")
	}
	valid, upgrade, err := hasher.Verify(password, hash)
	check(t, err)
	if !valid || upgrade {
		t.Fatal("expected valid hash with current settings")
	}
	valid, _, err = hasher.Verify("wrong", hash)
	check(t, err)
	if valid {
		t.Fatal("wrong password verified")
	}
	next := hasher
	next.Iterations++
	valid, upgrade, err = next.Verify(password, hash)
	check(t, err)
	if !valid || !upgrade {
		t.Fatal("expected hash upgrade")
	}
	_, _, err = hasher.Verify(password, "$argon2id$v=19$m=999999999,t=1,p=1$AA$AA")
	if err == nil {
		t.Fatal("unbounded parameters accepted")
	}
}

type liveProvider struct {
	calls  atomic.Int64
	err    error
	grants vigilia.Grants
}

func (p *liveProvider) Grants(context.Context, string) (vigilia.Grants, error) {
	p.calls.Add(1)
	return p.grants, p.err
}

func TestAuthorizationProviderAndReservedClaims(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	conf := configuration(newClock())
	deps := dependencies(store)
	provider := &liveProvider{grants: vigilia.Grants{Roles: []string{"admin"}, Permissions: []string{"edit"}}}
	deps.Roles = provider
	a, err := vigilia.New(conf, deps)
	check(t, err)
	register(t, a, "provider")
	token := login(t, a, "provider", password)
	request := principal(t, a, token.AccessToken)
	provider.calls.Store(0)
	check(t, a.ValidateRoles(request, "admin"))
	check(t, a.ValidateLivePermissions(request, "edit"))
	if provider.calls.Load() != 1 {
		t.Fatalf("expected one role lookup per request, got %d", provider.calls.Load())
	}
	provider.err = errors.New("database offline")
	fresh := principal(t, a, token.AccessToken)
	expect(t, a.ValidateRoles(fresh, "admin"), vigilia.ErrUnavailable)
	expect(t, a.Authorize(fresh, vigilia.Any(vigilia.HasRole("admin"), vigilia.HasPermission("edit"))), vigilia.ErrUnavailable)
	check(t, a.ValidatePermissions(fresh, "edit"))
	deps.Claims = func(context.Context, vigilia.User) (map[string]any, error) {
		return map[string]any{"sub": "another-user"}, nil
	}
	provider.err = nil
	b, err := vigilia.New(conf, deps)
	check(t, err)
	_, err = b.Login(ctx, vigilia.LoginInput{Identifier: "provider", Password: password})
	expect(t, err, vigilia.ErrUnavailable)
}

func TestDefaultRateLimiterAndLoginMode(t *testing.T) {
	ctx := context.Background()
	conf := configuration(newClock())
	conf.LoginMode = vigilia.EmailLogin
	deps := dependencies(memory.New())
	deps.RateLimiter = nil
	a, err := vigilia.New(conf, deps)
	check(t, err)
	_, err = a.Register(ctx, vigilia.RegisterInput{Username: "only-username", Password: password})
	expect(t, err, vigilia.ErrInvalidInput)
	register(t, a, "limited")
	for range 10 {
		_, err = a.Login(ctx, vigilia.LoginInput{Identifier: "limited@example.test", Password: "wrong"})
		expect(t, err, vigilia.ErrUnauthorized)
	}
	_, err = a.Login(ctx, vigilia.LoginInput{Identifier: "limited@example.test", Password: password})
	expect(t, err, vigilia.ErrRateLimited)
	_, err = a.Login(ctx, vigilia.LoginInput{Identifier: "limited", Password: password})
	expect(t, err, vigilia.ErrUnauthorized)
}

func provisioningContract(t *testing.T, store vigilia.Store) {
	ctx := context.Background()
	clock := newClock()
	conf := configuration(clock)
	conf.LoginMode = vigilia.EmailLogin
	conf.ValidateSessions = true
	deps := dependencies(store)
	provisioner, err := vigilia.NewProvisioner(conf, store, deps.Passwords)
	check(t, err)
	input := vigilia.RegisterInput{Email: "Provisioned@Example.Test", Password: password}
	_, err = provisioner.CreateAccount(ctx, input, vigilia.Grants{Roles: []string{""}})
	expect(t, err, vigilia.ErrInvalidInput)
	user, err := provisioner.CreateAccount(ctx, input, vigilia.Grants{Roles: []string{"admin"}})
	check(t, err)
	if user.Email != "provisioned@example.test" {
		t.Fatal("email not normalized")
	}
	_, err = provisioner.CreateAccount(ctx, input, vigilia.Grants{})
	expect(t, err, vigilia.ErrConflict)
	check(t, store.Read(ctx, func(tx vigilia.Reader) error {
		account, err := tx.Account(user.ID)
		if err != nil {
			return err
		}
		if account.PasswordHash == password || !bytes.HasPrefix([]byte(account.PasswordHash), []byte("$argon2id$")) {
			t.Fatal("password is not hashed")
		}
		return nil
	}))
	auth, err := vigilia.New(conf, deps)
	check(t, err)
	pair := login(t, auth, user.Email, password)
	check(t, auth.ValidateRoles(principal(t, auth, pair.AccessToken), "admin"))
	updated, err := provisioner.ReplacePassword(ctx, input.Email, changed)
	check(t, err)
	if updated.ID != user.ID {
		t.Fatal("user identity changed")
	}
	_, err = auth.ValidateToken(ctx, pair.AccessToken)
	expect(t, err, vigilia.ErrUnauthorized)
	_, err = auth.Login(ctx, vigilia.LoginInput{Identifier: user.Email, Password: password})
	expect(t, err, vigilia.ErrUnauthorized)
	pair = login(t, auth, user.Email, changed)
	check(t, auth.ValidateRoles(principal(t, auth, pair.AccessToken), "admin"))
}
