package vigilia

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

type Middleware = func(http.Handler) http.Handler

func (a *Authenticator) Authenticate() Middleware           { return a.authenticate(false) }
func (a *Authenticator) OptionalAuthentication() Middleware { return a.authenticate(true) }

func (a *Authenticator) authenticate(optional bool) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			headers := r.Header.Values("Authorization")
			if len(headers) == 0 && optional {
				next.ServeHTTP(w, r)
				return
			}
			if len(headers) != 1 {
				WriteError(w, ErrUnauthorized)
				return
			}
			parts := strings.Fields(headers[0])
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				WriteError(w, ErrUnauthorized)
				return
			}
			principal, err := a.ValidateToken(r.Context(), parts[1])
			if err != nil {
				WriteError(w, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), principal)))
		})
	}
}

func authorizationMiddleware(check func(context.Context) error) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := check(r.Context()); err != nil {
				WriteError(w, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (a *Authenticator) Require(policy Policy) Middleware {
	return authorizationMiddleware(func(ctx context.Context) error { return a.Authorize(ctx, policy) })
}
func (a *Authenticator) RequireClaims(policies ...Policy) Middleware {
	return a.Require(All(policies...))
}
func (a *Authenticator) RequirePermissions(permissions ...string) Middleware {
	return a.Require(permissionPolicies(permissions, HasPermission))
}
func (a *Authenticator) RequireLivePermissions(permissions ...string) Middleware {
	return a.Require(permissionPolicies(permissions, HasLivePermission))
}
func (a *Authenticator) RequireRoles(roles ...string) Middleware {
	return a.Require(permissionPolicies(roles, HasRole))
}

// RequireLiveSession is used after Authenticate on endpoints that require
// immediate session revocation even when normal authentication is stateless.
func (a *Authenticator) RequireLiveSession() Middleware {
	return authorizationMiddleware(a.ValidateSession)
}

func HTTPError(err error) (status int, detail string) {
	switch {
	case errors.Is(err, ErrUnauthorized):
		return http.StatusUnauthorized, "Invalid or expired credentials."
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden, "Access denied."
	case errors.Is(err, ErrInvalidInput):
		return http.StatusBadRequest, "Invalid input."
	case errors.Is(err, ErrConflict):
		return http.StatusConflict, "Account already exists."
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "Record not found."
	case errors.Is(err, ErrRateLimited):
		return http.StatusTooManyRequests, "Too many attempts."
	default:
		return http.StatusServiceUnavailable, "Authentication service unavailable."
	}
}

func WriteError(w http.ResponseWriter, err error) {
	status, detail := HTTPError(err)
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "about:blank", "title": http.StatusText(status), "status": status, "detail": detail})
}
