package siesta_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	router "github.com/brustolin/siesta"
	"github.com/brustolin/vigilia"
	"github.com/brustolin/vigilia/memory"
	adapter "github.com/brustolin/vigilia/siesta"
)

func newAuth(t *testing.T, delivery vigilia.RecoveryDelivery) *vigilia.Authenticator {
	t.Helper()
	auth, err := vigilia.New(vigilia.Config{Tokens: vigilia.TokenConfig{Issuer: "issuer", Audience: "api",
		SigningKey: vigilia.SigningKey{ID: "test", Algorithm: "HS256", Key: bytes.Repeat([]byte{18}, 32)}}},
		vigilia.Dependencies{Store: memory.New(), Passwords: vigilia.Argon2id{Memory: 128, Iterations: 1, Parallelism: 1}, Delivery: delivery})
	if err != nil {
		t.Fatal(err)
	}
	return auth
}
func request(t *testing.T, app http.Handler, method, path, body, access string, status int) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if access != "" {
		r.Header.Set("Authorization", "Bearer "+access)
	}
	w := httptest.NewRecorder()
	app.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s %s: expected status %d, got %d: %s", method, path, status, w.Code, w.Body)
	}
	return w
}
func pairFrom(t *testing.T, w *httptest.ResponseRecorder) vigilia.TokenPair {
	t.Helper()
	var pair vigilia.TokenPair
	if err := json.Unmarshal(w.Body.Bytes(), &pair); err != nil {
		t.Fatal(err)
	}
	if pair.TokenType != "Bearer" || pair.AccessToken == "" || pair.RefreshToken == "" {
		t.Fatal("missing token pair")
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("token response is cacheable")
	}
	return pair
}
func jsonBody(fields map[string]string) string { b, _ := json.Marshal(fields); return string(b) }

func TestEndpoints(t *testing.T) {
	var reset string
	auth := newAuth(t, func(_ context.Context, _ vigilia.User, token string) error { reset = token; return nil })
	app := router.New()
	if err := adapter.Register(app, auth, adapter.Options{Enabled: []adapter.Endpoint{adapter.Login, adapter.RegisterUser, adapter.Renew, adapter.Logout, adapter.LogoutAll, adapter.ChangePassword, adapter.Me, adapter.ForgotPassword, adapter.ResetPassword}}); err != nil {
		t.Fatal(err)
	}
	app.Get("/optional", func(ctx context.Context, _ router.Empty) (bool, error) {
		_, ok := vigilia.PrincipalFromContext(ctx)
		return ok, nil
	}, auth.OptionalAuthentication())
	app.Get("/admin", func(context.Context, router.Empty) (string, error) { return "ok", nil }, auth.Authenticate(), auth.RequireRoles("admin"))
	app.Get("/live", func(context.Context, router.Empty) (string, error) { return "ok", nil }, auth.Authenticate(), auth.RequireLiveSession())
	pass := "a strong password long enough"
	reg := request(t, app, "POST", "/auth/register", jsonBody(map[string]string{"username": "ada", "password": pass}), "", 201)
	var user vigilia.User
	if err := json.Unmarshal(reg.Body.Bytes(), &user); err != nil {
		t.Fatal(err)
	}
	w := request(t, app, "POST", "/auth/login", `{"identifier":"ada","password":"wrong"}`, "", 401)
	if w.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("missing bearer challenge")
	}
	pair := pairFrom(t, request(t, app, "POST", "/auth/login", jsonBody(map[string]string{"identifier": "ada", "password": pass}), "", 200))
	request(t, app, "GET", "/auth/me", "", pair.AccessToken, 200)
	request(t, app, "GET", "/auth/me", "", "", 401)
	request(t, app, "GET", "/optional", "", "", 200)
	request(t, app, "GET", "/optional", "", "invalid", 401)
	request(t, app, "GET", "/admin", "", pair.AccessToken, 403)
	if err := auth.SetGrants(context.Background(), user.ID, vigilia.Grants{Roles: []string{"admin"}}); err != nil {
		t.Fatal(err)
	}
	request(t, app, "GET", "/admin", "", pair.AccessToken, 200)
	newPair := pairFrom(t, request(t, app, "POST", "/auth/renew", jsonBody(map[string]string{"refresh_token": pair.RefreshToken}), "", 200))
	request(t, app, "POST", "/auth/logout", jsonBody(map[string]string{"refresh_token": newPair.RefreshToken}), "", 204)
	request(t, app, "GET", "/live", "", newPair.AccessToken, 401)
	pair = pairFrom(t, request(t, app, "POST", "/auth/login", jsonBody(map[string]string{"identifier": "ada", "password": pass}), "", 200))
	changed := "a much longer new secure password"
	request(t, app, "PUT", "/auth/password", jsonBody(map[string]string{"current_password": pass, "new_password": changed}), pair.AccessToken, 204)
	request(t, app, "POST", "/auth/renew", jsonBody(map[string]string{"refresh_token": pair.RefreshToken}), "", 401)
	request(t, app, "POST", "/auth/forgot-password", `{"identifier":"ada"}`, "", 204)
	if reset == "" {
		t.Fatal("reset callback not invoked")
	}
	request(t, app, "POST", "/auth/reset-password", jsonBody(map[string]string{"reset_token": reset, "new_password": pass}), "", 204)
	pair = pairFrom(t, request(t, app, "POST", "/auth/login", jsonBody(map[string]string{"identifier": "ada", "password": pass}), "", 200))
	request(t, app, "POST", "/auth/logout-all", "", pair.AccessToken, 204)
	request(t, app, "GET", "/live", "", pair.AccessToken, 401)
}
func TestEndpointSelection(t *testing.T) {
	auth := newAuth(t, nil)
	app := router.New()
	if err := adapter.Register(app, auth, adapter.Options{Prefix: "/identity", Disabled: []adapter.Endpoint{adapter.Renew}, MaxBodyBytes: 32}); err != nil {
		t.Fatal(err)
	}
	request(t, app, "POST", "/identity/register", `{}`, "", 404)
	request(t, app, "POST", "/identity/renew", `{}`, "", 404)
	request(t, app, "POST", "/identity/forgot-password", `{}`, "", 404)
	request(t, app, "POST", "/identity/login", strings.Repeat("x", 33), "", 413)
	request(t, app, "GET", "/identity/me", "", "", 401)
	other := router.New()
	if err := adapter.Register(other, auth, adapter.Options{Enabled: []adapter.Endpoint{adapter.Login}, Overrides: map[adapter.Endpoint]any{adapter.Login: func(context.Context, router.Empty) (string, error) { return "replacement", nil }}}); err != nil {
		t.Fatal(err)
	}
	request(t, other, "POST", "/auth/login", "", "", 200)
	request(t, other, "GET", "/auth/me", "", "", 404)
}
