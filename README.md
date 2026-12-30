# Vigilia

Reusable JWT authentication, session management, and authorization for Go. The core depends on storage and identity interfaces, so consumers can use their own user models or the supplied implementations.

## Packages

| Package | Responsibility |
| --- | --- |
| `vigilia` | Authentication services, JWT and password hashing, policies, context, net/http middleware, and repository interfaces |
| `vigilia/standard` | Ready-to-use account, session, recovery, and grant models |
| `vigilia/memory` | Transactional, concurrency-safe, process-local storage for development, tests, and small in-memory applications |
| `vigilia/postgresql` | PostgreSQL storage and explicit versioned migrations using pgx |
| `vigilia/siesta` | Typed Siesta endpoint registration |

Requires Go 1.27 or newer. JWT signing and verification use golang-jwt/jwt v5. PostgreSQL and Siesta are optional imports.

## Start an example

```sh
export VIGILIA_SIGNING_KEY="$(openssl rand -base64 32)"
go run ./examples/basic
```

Register a user and log in:

```sh
curl -i -X POST http://127.0.0.1:8080/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"username":"ada","email":"ada@example.test","password":"a sufficiently long passphrase"}'

curl -i -X POST http://127.0.0.1:8080/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"identifier":"ada","password":"a sufficiently long passphrase"}'
```

Use the returned access token as an `Authorization: Bearer <accessToken>` header on protected requests. This example listens on loopback and deliberately uses volatile storage. Deploy behind HTTPS and persist signing keys securely.

## Construct an authenticator

```go
store := memory.New()
auth, err := vigilia.New(vigilia.Config{
    Tokens: vigilia.TokenConfig{
        Issuer: "my-service",
        Audience: "my-api",
        SigningKey: vigilia.SigningKey{
            ID: "2026-01", Algorithm: "HS256", Key: signingSecret,
        },
    },
    LoginMode: vigilia.EitherLogin,
}, vigilia.Dependencies{Store: store})
if err != nil {
    return err
}
```

Here `signingSecret` must contain at least 32 cryptographically random bytes. HS256 and EdDSA (Ed25519) are supported. Configure a stable issuer and audience and use independent signing credentials for unrelated applications.

For PostgreSQL, replace the memory store with:

```go
store, err := postgresql.Open(ctx, connectionString)
if err != nil {
    return err
}
defer store.Close()
if err := store.Migrate(ctx); err != nil {
    return err
}
```

Run `Migrate` as part of database provisioning or deployment. The initial migration creates the `vgl` schema and its tables, with version and checksum tracking in `vgl.migrations`. The migration role needs permission to create the schema and its objects. For an existing `*pgxpool.Pool`, use `postgresql.New(pool)`; the application retains ownership and closes that pool. All Vigilia tables are schema-qualified, so the adapter works independently of the configured PostgreSQL search path.

## Register HTTP endpoints

```go
app := siesta.New()
err := vigiliahttp.Register(app, auth, vigiliahttp.Options{
    Disabled: []vigiliahttp.Endpoint{vigiliahttp.LogoutAll},
})
if err != nil {
    return err
}
```

Import `github.com/brustolin/siesta` and alias `github.com/brustolin/vigilia/siesta` as `vigiliahttp`. The registration prefix defaults to `/auth`. To mount on an already-prefixed router, set `Prefix: "/"`.

Set `Enabled` to a list for an exact selection, or use `Disabled` to remove routes from the default selection. Registration is opt-in. Recovery routes are included by default when an application delivery callback is provided. `Overrides` accepts replacement typed Siesta handlers on the selected routes. The middleware, request body limits, and endpoint authentication still apply.

| Method | Path | Request body | Success |
| --- | --- | --- | --- |
| POST | /auth/register | email and/or username, password | 201, safe user |
| POST | /auth/login | identifier, password | 200, token pair |
| POST | /auth/renew | refreshToken | 200, new token pair |
| POST | /auth/logout | refreshToken | 204 |
| POST | /auth/logout-all | Bearer access token | 204 |
| PUT | /auth/password | currentPassword, newPassword, bearer access token | 204 |
| GET | /auth/me | Bearer access token | 200, safe user |
| POST | /auth/forgot-password | identifier | 204 |
| POST | /auth/reset-password | resetToken, newPassword | 204 |

Login and renew return JSON with `accessToken`, `refreshToken`, `tokenType` (Bearer), and `expiresIn` (seconds). Responses are marked `Cache-Control: no-store`. Password changes and resets revoke existing sessions, so clients log in again. Logout uses the refresh token to identify the session even when its access token is expired.

## Authentication and authorization

Core middleware is ordinary `net/http` middleware. For Siesta, apply it to a group or endpoint:

```go
protected := app.Group("/admin")
protected.Use(auth.Authenticate())
protected.Get("/feedback", handler,
    auth.Require(vigilia.Any(
        vigilia.HasRole("administrator"),
        vigilia.HasLivePermission("feedback:read"),
    )),
)
```

Use `OptionalAuthentication()` on public routes that also support logged-in users. A missing header is allowed; invalid or malformed supplied credentials receive 401. Authentication middleware makes a verified principal available:

```go
principal, ok := vigilia.PrincipalFromContext(ctx)
if !ok {
    return vigilia.ErrUnauthorized
}
userID := principal.UserID()
sessionID := principal.SessionID()
claims := principal.Claims() // defensive copy
```

Use the same policy functions for manual authorization:

```go
err := auth.Authorize(ctx, vigilia.All(
    vigilia.ClaimEquals("email_verified", true),
    vigilia.HasPermission("feedback:write"),
))
```

Outside HTTP, validate an access token with `auth.ValidateToken(ctx, rawToken)`, then construct a request-scoped context with `vigilia.WithPrincipal(ctx, principal)`. Use contexts only for the operation or request for which credentials were validated.

| Policy | Data source |
| --- | --- |
| HasClaim, ClaimEquals | Verified JWT |
| HasPermission | JWT permissions snapshot |
| HasRole | Live role provider |
| HasLivePermission | Live role and permission provider |
| All, Any | Composite policies |
| CustomPolicy | Application-defined resource-aware logic |

`RequireClaims`, `RequirePermissions`, `RequireRoles`, and their manual `ValidateClaims`, `ValidatePermissions`, `ValidateRoles` equivalents require all specified conditions. For live permissions, use `RequireLivePermissions` and `ValidateLivePermissions`. Use `Any` when at least one condition is sufficient. Empty or invalid policy definitions fail closed. Policy provider errors fail the request. Live grants are fetched at most once per authenticator per request.

Trusted application administration can assign global roles and permissions using `auth.SetGrants(ctx, userID, vigilia.Grants{Roles: []string{"administrator"}})` and associate permissions with roles through `auth.SetRolePermissions`. These APIs are designed to be called by application code that has already authorized the administrator. They do not register public administration endpoints. A role's permissions are combined with direct permissions. Standard live grant lookups also reject disabled accounts. Custom role providers can implement their own account-status checks. Role and live permission changes are visible on subsequent requests. Token permission changes become visible when the access token is replaced or expires.

Applications implement resource ownership and tenant-related checks with `CustomPolicy(func(ctx context.Context, p vigilia.Principal) (bool, error) { ... })`. Vigilia keeps roles global.

## Sessions, signing keys, and renewal

Access tokens are signed JWTs. Refresh tokens are opaque 256-bit random secrets and only their hashes are saved. Every successful renewal consumes one refresh credential and issues another within the same session. Reuse of a consumed refresh credential revokes that session. Clients should serialize renewal requests and obtain fresh credentials if replay detection ends a session.

By default, validation of access tokens is stateless. Existing access tokens remain valid until their expiration after logout, account suspension, password replacement, or replay revocation. To enforce these changes immediately on a route, use `auth.Authenticate(), auth.RequireLiveSession()`. To do so everywhere, set `Config.ValidateSessions: true`. Manual callers can invoke `auth.ValidateSession(ctx)`. Renewal and sensitive account operations always consult persistent account and session state.

To rotate keys, configure a new signing key with a unique ID and retain the old verification key in `TokenConfig.VerificationKeys` for the duration of any outstanding access tokens. Ed25519 verification keys may be public keys. Configure keys securely and consistently across replicas. Vigilia validates algorithm, key ID, signature, type, issuer, audience, subject, session ID, token ID, expiration, issued-at and optional not-before claims. Custom claims may not overwrite reserved fields. Claims providers must derive permissions and other security-sensitive claims from authoritative application data. JWT signing does not encrypt the payload.

Session cleanup can be scheduled by calling `auth.Cleanup(ctx)`. Consumed refresh records remain available until the session absolute expiry, so replay detection continues to work.

## Configuration defaults

| Setting | Default |
| --- | --- |
| LoginMode | EitherLogin |
| AccessLifetime | 15 minutes |
| SessionLifetime | 30 days absolute |
| SessionIdleTimeout | 30 days (or configured session lifetime) |
| RecoveryLifetime | 30 minutes |
| ClockTolerance | 0, configurable |
| MaxTokenBytes | 8192 |
| MinPasswordBytes / MaxPasswordBytes | 15 / 1024 |
| PasswordHasher | Argon2id, 19 MiB, 2 iterations, 1 lane |
| MaxConcurrentPasswordOperations | 4 |
| ValidateSessions | false |
| Endpoint MaxBodyBytes | 64 KiB |
| Rate limiter | Process-local, 10 attempts per identifier and operation per minute, 300 per operation per minute |

Adjust Argon2id settings to suit deployment resources and supply a `PasswordPolicy` for additional strength requirements. Successful logins upgrade hashes when configured memory and work parameters are stronger. For deployments with several instances, inject a shared `RateLimiter` and apply request limits at the edge. The limiter receives operation and normalized identifier, or a digest for token-based operations.

## Password recovery and extension points

```go
deps := vigilia.Dependencies{
    Store: store,
    Delivery: func(ctx context.Context, user vigilia.User, resetToken string) error {
        return mailQueue.EnqueuePasswordReset(ctx, user.Email, resetToken)
    },
    Claims: func(ctx context.Context, user vigilia.User) (map[string]any, error) {
        return appClaims(ctx, user.ID)
    },
}
```

`Delivery` is invoked after the reset record has been committed. The application owns the delivery mechanism, message format, and retry strategy. An unknown or disabled account, or delivery failure, returns the same generic recovery response; delivery failure is reported through the audit hook. Keep delivery callbacks quick and avoid posting or logging reset secrets.

The application can replace `PasswordHasher`, `RoleProvider`, `ClaimsProvider`, `RateLimiter`, and the transactional `Store`. Lifecycle callbacks in `Hooks` include before and after login and registration, password change, session revocation, and audit events. Before callbacks may veto operations. After callbacks and audit functions execute following commit and should handle external delivery and logging independently. Secret values are never included in Vigilia's audit event structure.

The core projects accounts into `vigilia.Account` (credential-bearing) and `vigilia.User` (safe public attributes). The `standard` package aliases these projections so both supplied stores share the same model. Applications may map custom database rows or embed the projections. `Config.NewUserID` can generate application-specific stable identifiers; the default generates UUIDv7 strings. For registration with additional application fields, use a custom endpoint and application store or trusted provisioning service.

Implement the `Store.Read` and `Store.Write` contracts with the application repository. Reads provide a consistent view and writes must be atomic and roll back on errors. A write callback may be retried after a serialization conflict; it must only operate on the supplied transaction. Credentials, sessions, reset secrets, roles and permissions may be mapped to existing tables. The supplied PostgreSQL adapter uses serializable transactions and retries transient serialization failures. The memory adapter is a copy-on-write reference implementation and does not persist through restarts.

## Verification

```sh
go test ./...
go vet ./...
go test -race ./...
```

For PostgreSQL integration tests, point at a disposable database server using a role with permission to create databases. The suite creates and drops a uniquely named test database, runs migrations twice, verifies the `vgl` schema, and exercises the same lifecycle, policy, rollback and concurrent refresh tests as the in-memory adapter.

```sh
docker run --rm -p 127.0.0.1:55432:5432 \
  -e POSTGRES_USER=vigilia -e POSTGRES_PASSWORD=vigilia_test \
  -e POSTGRES_DB=vigilia postgres:17-alpine

# From another terminal:
VIGILIA_TEST_DATABASE_URL='postgres://vigilia:vigilia_test@127.0.0.1:55432/vigilia?sslmode=disable' \
  go test -race ./...
```

## Further reading

- [RFC 8725 — JWT best current practices](https://www.rfc-editor.org/rfc/rfc8725.html)
- [RFC 9700 — refresh token security](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14)
- [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [OWASP authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)

### Administrative provisioning

Use `vigilia.NewProvisioner(config, store, nil)` in trusted administrative tools without configuring token signing. `CreateAccount` atomically stores the credential hash and initial grants; `ReplacePassword` retains grants and revokes sessions and recovery tokens. Authenticate and authorize callers before exposing these operations. PostgreSQL stores also expose `VerifySchema(ctx)` to check the installed migration without changing it.
