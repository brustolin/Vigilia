# Changelog

## 0.1.0

Initial release.

### Added

- Configurable JWT access tokens with HS256 and EdDSA signing, claim validation, and signing key rotation.
- Required and optional authentication middleware with a verified principal in the request context.
- Claim, role, and permission validation through middleware and programmatic APIs.
- Composable authorization policies with support for custom, all-of, and any-of conditions.
- Database-backed global roles and permissions with request-scoped caching.
- Session management with rotating refresh tokens, replay detection, individual and global logout, and optional live session validation.
- Email and username authentication, account registration, password changes, and password recovery with application-provided delivery callbacks.
- Configurable Argon2id password hashing, password policies, and automatic hash upgrades.
- Rate limiting, lifecycle hooks, audit events, and account suspension.
- Router-independent core authentication services and configurable Siesta endpoint registration.
- Standard user, credential, session, recovery, and authorization models.
- Transactional in-memory and PostgreSQL storage adapters with support for custom repositories.
- Versioned PostgreSQL migrations and support for injected or managed connection pools.
- Documentation, a runnable example, and unit, concurrency, and PostgreSQL integration tests.
