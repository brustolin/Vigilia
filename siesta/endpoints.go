// Package siesta registers Vigilia's typed authentication endpoints with Siesta.
package siesta

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	router "github.com/brustolin/siesta"
	"github.com/brustolin/vigilia"
)

type Endpoint string

const (
	Login          Endpoint = "login"
	RegisterUser   Endpoint = "register"
	Renew          Endpoint = "renew"
	Logout         Endpoint = "logout"
	LogoutAll      Endpoint = "logout-all"
	ChangePassword Endpoint = "password"
	Me             Endpoint = "me"
	ForgotPassword Endpoint = "forgot-password"
	ResetPassword  Endpoint = "reset-password"
)

type Options struct {
	// Prefix defaults to /auth. Use "/" for an already prefixed router.
	Prefix string
	// Enabled nil registers default endpoints; an explicit empty slice
	// registers none. Registration is opt-in; recovery defaults to enabled
	// only when the Authenticator has a delivery callback.
	Enabled  []Endpoint
	Disabled []Endpoint
	// Overrides provide alternative typed Siesta handlers on the same route.
	// Endpoint authentication and request limits still apply.
	Overrides    map[Endpoint]any
	Middleware   []vigilia.Middleware
	MaxBodyBytes int64
}

type route struct {
	endpoint     Endpoint
	method, path string
	handler      any
	protected    bool
}

// Register mounts the selected endpoints before the Siesta app begins serving.
func Register(root router.Router, auth *vigilia.Authenticator, options Options) error {
	if root == nil || auth == nil {
		return fmt.Errorf("router and authenticator are required")
	}
	if options.Prefix == "" {
		options.Prefix = "/auth"
	}
	if !strings.HasPrefix(options.Prefix, "/") {
		return fmt.Errorf("invalid auth route prefix")
	}
	if options.MaxBodyBytes == 0 {
		options.MaxBodyBytes = 64 << 10
	}
	if options.MaxBodyBytes < 1 {
		return fmt.Errorf("invalid authentication body limit")
	}
	h := handlers{auth: auth}
	routes := []route{
		{Login, http.MethodPost, "/login", h.login, false},
		{RegisterUser, http.MethodPost, "/register", h.register, false},
		{Renew, http.MethodPost, "/renew", h.renew, false},
		{Logout, http.MethodPost, "/logout", h.logout, false},
		{LogoutAll, http.MethodPost, "/logout-all", h.logoutAll, true},
		{ChangePassword, http.MethodPut, "/password", h.changePassword, true},
		{Me, http.MethodGet, "/me", h.me, true},
		{ForgotPassword, http.MethodPost, "/forgot-password", h.forgot, false},
		{ResetPassword, http.MethodPost, "/reset-password", h.reset, false},
	}
	known := map[Endpoint]bool{}
	for _, r := range routes {
		known[r.endpoint] = true
	}
	selected := map[Endpoint]bool{}
	if options.Enabled == nil {
		for _, r := range routes {
			selected[r.endpoint] = r.endpoint != RegisterUser
		}
		selected[ForgotPassword] = auth.RecoveryEnabled()
		selected[ResetPassword] = auth.RecoveryEnabled()
	} else {
		for _, e := range options.Enabled {
			if !known[e] {
				return fmt.Errorf("unknown endpoint %q", e)
			}
			selected[e] = true
		}
	}
	for _, e := range options.Disabled {
		if !known[e] {
			return fmt.Errorf("unknown endpoint %q", e)
		}
		selected[e] = false
	}
	for e, handler := range options.Overrides {
		if !known[e] || handler == nil {
			return fmt.Errorf("invalid endpoint override %q", e)
		}
	}
	if selected[ForgotPassword] && !auth.RecoveryEnabled() && options.Overrides[ForgotPassword] == nil {
		return fmt.Errorf("forgot-password requires a recovery delivery callback")
	}
	group := root
	if options.Prefix != "/" {
		group = root.Group(options.Prefix)
	}
	for _, r := range routes {
		if !selected[r.endpoint] {
			continue
		}
		handler := r.handler
		if override := options.Overrides[r.endpoint]; override != nil {
			handler = override
		}
		middleware := []vigilia.Middleware{responseHeaders, limitBody(options.MaxBodyBytes)}
		middleware = append(middleware, options.Middleware...)
		if r.protected {
			middleware = append(middleware, auth.Authenticate())
		}
		group.Map(r.method, r.path, handler, middleware...)
	}
	return nil
}

type headerWriter struct{ http.ResponseWriter }

func (w headerWriter) WriteHeader(status int) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w headerWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func responseHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(headerWriter{w}, r)
	})
}
func limitBody(max int64) vigilia.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body == nil || r.Body == http.NoBody {
				next.ServeHTTP(w, r)
				return
			}
			if r.ContentLength > max {
				bodyTooLarge(w)
				return
			}
			limited := http.MaxBytesReader(w, r.Body, max)
			data, err := io.ReadAll(limited)
			_ = limited.Close()
			if err != nil {
				var oversized *http.MaxBytesError
				if errors.As(err, &oversized) {
					bodyTooLarge(w)
				} else {
					vigilia.WriteError(w, vigilia.ErrInvalidInput)
				}
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(data))
			next.ServeHTTP(w, r)
		})
	}
}
func bodyTooLarge(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusRequestEntityTooLarge)
	_, _ = io.WriteString(w, `{"type":"about:blank","title":"Request Entity Too Large","status":413,"detail":"Request body exceeds the configured limit."}`)
}
func apiError(err error) error {
	if err == nil {
		return nil
	}
	status, detail := vigilia.HTTPError(err)
	return router.Error{Status: status, Message: detail}
}

type handlers struct{ auth *vigilia.Authenticator }
type body[T any] struct {
	Body T `siesta:"body"`
}
type registerBody struct {
	Email    *string `json:"email"`
	Username *string `json:"username"`
	Password string  `json:"password"`
}
type renewBody struct {
	RefreshToken string `json:"refresh_token"`
}
type changeBody struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}
type recoveryBody struct {
	Identifier string `json:"identifier"`
}
type resetBody struct {
	ResetToken  string `json:"reset_token"`
	NewPassword string `json:"new_password"`
}

func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
func (h handlers) login(ctx context.Context, r body[vigilia.LoginInput]) (vigilia.TokenPair, error) {
	pair, err := h.auth.Login(ctx, r.Body)
	return pair, apiError(err)
}
func (h handlers) register(ctx context.Context, r body[registerBody]) (router.Response[vigilia.User], error) {
	user, err := h.auth.Register(ctx, vigilia.RegisterInput{Email: value(r.Body.Email), Username: value(r.Body.Username), Password: r.Body.Password})
	return router.Created(user), apiError(err)
}
func (h handlers) renew(ctx context.Context, r body[renewBody]) (vigilia.TokenPair, error) {
	pair, err := h.auth.Renew(ctx, r.Body.RefreshToken)
	return pair, apiError(err)
}
func (h handlers) logout(ctx context.Context, r body[renewBody]) (router.Response[router.Empty], error) {
	return router.NoContent(), apiError(h.auth.Logout(ctx, r.Body.RefreshToken))
}
func (h handlers) logoutAll(ctx context.Context, _ router.Empty) (router.Response[router.Empty], error) {
	return router.NoContent(), apiError(h.auth.LogoutAll(ctx))
}
func (h handlers) changePassword(ctx context.Context, r body[changeBody]) (router.Response[router.Empty], error) {
	return router.NoContent(), apiError(h.auth.ChangePassword(ctx, r.Body.CurrentPassword, r.Body.NewPassword))
}
func (h handlers) me(ctx context.Context, _ router.Empty) (vigilia.User, error) {
	user, err := h.auth.CurrentUser(ctx)
	return user, apiError(err)
}
func (h handlers) forgot(ctx context.Context, r body[recoveryBody]) (router.Response[router.Empty], error) {
	return router.NoContent(), apiError(h.auth.BeginPasswordRecovery(ctx, r.Body.Identifier))
}
func (h handlers) reset(ctx context.Context, r body[resetBody]) (router.Response[router.Empty], error) {
	return router.NoContent(), apiError(h.auth.ResetPassword(ctx, r.Body.ResetToken, r.Body.NewPassword))
}
