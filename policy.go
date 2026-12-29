package vigilia

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sync"
)

// Principal contains verified claims. Its zero value is unauthenticated.
type Principal struct {
	userID, sessionID string
	claims            map[string]any
	authority         *tokenManager
}

func (p Principal) UserID() string         { return p.userID }
func (p Principal) SessionID() string      { return p.sessionID }
func (p Principal) Claims() map[string]any { return cloneClaims(p.claims) }
func (p Principal) Claim(name string) (any, bool) {
	value, ok := p.Claims()[name]
	return value, ok
}

type principalKey struct{}
type grantResult struct {
	once   sync.Once
	grants Grants
	err    error
}

type requestIdentity struct {
	principal Principal
	mu        sync.Mutex
	cache     map[*Authenticator]*grantResult
}

// WithPrincipal installs the result of a successful ValidateToken call.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, &requestIdentity{principal: p, cache: map[*Authenticator]*grantResult{}})
}
func identity(ctx context.Context) (*requestIdentity, bool) {
	value, ok := ctx.Value(principalKey{}).(*requestIdentity)
	return value, ok && value != nil && value.principal.userID != "" && value.principal.sessionID != ""
}
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	value, ok := identity(ctx)
	if !ok {
		return Principal{}, false
	}
	return value.principal, true
}

type evaluation struct {
	auth     *Authenticator
	identity *requestIdentity
}

func (e evaluation) liveGrants(ctx context.Context) (Grants, error) {
	id := e.identity
	id.mu.Lock()
	result := id.cache[e.auth]
	if result == nil {
		result = &grantResult{}
		id.cache[e.auth] = result
	}
	id.mu.Unlock()
	result.once.Do(func() { result.grants, result.err = e.auth.loadGrants(ctx, id.principal.userID) })
	return result.grants, result.err
}

// Policy is a composable authorization condition. Construct policies using
// the functions below. CustomPolicy supports resource-specific checks.
type Policy struct {
	evaluate func(context.Context, evaluation) (bool, error)
}

func CustomPolicy(fn func(context.Context, Principal) (bool, error)) Policy {
	if fn == nil {
		return Policy{}
	}
	return Policy{evaluate: func(ctx context.Context, e evaluation) (bool, error) { return fn(ctx, e.identity.principal) }}
}

func All(policies ...Policy) Policy { return combine(true, policies) }
func Any(policies ...Policy) Policy { return combine(false, policies) }

func combine(all bool, policies []Policy) Policy {
	children := append([]Policy(nil), policies...)
	if len(children) == 0 {
		return Policy{}
	}
	for _, child := range children {
		if child.evaluate == nil {
			return Policy{}
		}
	}
	return Policy{evaluate: func(ctx context.Context, e evaluation) (bool, error) {
		for _, child := range children {
			allowed, err := child.evaluate(ctx, e)
			if err != nil {
				return false, err
			}
			if all && !allowed {
				return false, nil
			}
			if !all && allowed {
				return true, nil
			}
		}
		return all, nil
	}}
}

// HasClaim requires a named claim to be present in the verified token.
func HasClaim(name string) Policy {
	if name == "" {
		return Policy{}
	}
	return Policy{evaluate: func(_ context.Context, e evaluation) (bool, error) {
		_, ok := e.identity.principal.claims[name]
		return ok, nil
	}}
}

func ClaimEquals(name string, expected any) Policy {
	if name == "" {
		return Policy{}
	}
	// Normalize the expected value to the same JSON representation used by JWTs.
	encoded, err := json.Marshal(expected)
	if err != nil {
		return Policy{}
	}
	var normalized map[string]any = cloneClaims(map[string]any{"value": json.RawMessage(encoded)})
	if normalized == nil {
		return Policy{}
	}
	return Policy{evaluate: func(_ context.Context, e evaluation) (bool, error) {
		actual, ok := e.identity.principal.claims[name]
		return ok && reflect.DeepEqual(actual, normalized["value"]), nil
	}}
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func HasPermission(permission string) Policy {
	if permission == "" {
		return Policy{}
	}
	return Policy{evaluate: func(_ context.Context, e evaluation) (bool, error) {
		permissions, ok := e.identity.principal.claims["permissions"].([]any)
		if !ok {
			return false, nil
		}
		for _, value := range permissions {
			if name, ok := value.(string); ok && name == permission {
				return true, nil
			}
		}
		return false, nil
	}}
}

func HasRole(role string) Policy {
	if role == "" {
		return Policy{}
	}
	return Policy{evaluate: func(ctx context.Context, e evaluation) (bool, error) {
		grants, err := e.liveGrants(ctx)
		return contains(grants.Roles, role), err
	}}
}

func HasLivePermission(permission string) Policy {
	if permission == "" {
		return Policy{}
	}
	return Policy{evaluate: func(ctx context.Context, e evaluation) (bool, error) {
		grants, err := e.liveGrants(ctx)
		return contains(grants.Permissions, permission), err
	}}
}

// Authorize checks an authenticated principal against a policy. Invalid policy
// definitions fail closed, as do provider errors.
func (a *Authenticator) Authorize(ctx context.Context, policy Policy) error {
	id, ok := identity(ctx)
	if !ok || id.principal.authority != a.tokens {
		return ErrUnauthorized
	}
	if policy.evaluate == nil {
		return fmt.Errorf("%w: invalid policy", ErrForbidden)
	}
	allowed, err := policy.evaluate(ctx, evaluation{auth: a, identity: id})
	if err != nil {
		return serviceError(err)
	}
	if !allowed {
		return ErrForbidden
	}
	return nil
}

func (a *Authenticator) ValidateClaims(ctx context.Context, policies ...Policy) error {
	return a.Authorize(ctx, All(policies...))
}
func permissionPolicies(names []string, fn func(string) Policy) Policy {
	policies := make([]Policy, len(names))
	for i, name := range names {
		policies[i] = fn(name)
	}
	return All(policies...)
}
func (a *Authenticator) ValidatePermissions(ctx context.Context, permissions ...string) error {
	return a.Authorize(ctx, permissionPolicies(permissions, HasPermission))
}
func (a *Authenticator) ValidateLivePermissions(ctx context.Context, permissions ...string) error {
	return a.Authorize(ctx, permissionPolicies(permissions, HasLivePermission))
}
func (a *Authenticator) ValidateRoles(ctx context.Context, roles ...string) error {
	return a.Authorize(ctx, permissionPolicies(roles, HasRole))
}
