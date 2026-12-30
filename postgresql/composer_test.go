package postgresql

import (
	"slices"
	"strings"
	"testing"
	"time"
)

type builder interface {
	build() (string, []any, error)
}

func TestComposer(t *testing.T) {
	now := time.Unix(1000, 0)
	injection := "user' OR true --"
	tests := []struct {
		name  string
		query builder
		sql   string
		args  []any
	}{
		{
			"select all",
			accounts.selectColumns(),
			`SELECT "id", "email", "username", "disabled", "password_hash" FROM "vgl"."accounts"`,
			nil,
		},
		{
			"select ordered columns and bind value",
			accounts.selectColumns(accounts.disabled, accounts.email).where(eq(accounts.id, injection)),
			`SELECT "disabled", "email" FROM "vgl"."accounts" WHERE "id" = $1`,
			[]any{injection},
		},
		{
			"insert ordered values",
			accounts.insert(accountValues{accounts.disabled: false, accounts.username: "user", accounts.email: nil, accounts.id: "id"}),
			`INSERT INTO "vgl"."accounts" ("id", "email", "username", "disabled") VALUES ($1, $2, $3, $4)`,
			[]any{"id", nil, "user", false},
		},
		{
			"update multiple columns",
			accounts.update(accountValues{accounts.disabled: true, accounts.email: nil}).where(eq(accounts.id, "id")),
			`UPDATE "vgl"."accounts" SET "email" = $1, "disabled" = $2 WHERE "id" = $3`,
			[]any{nil, true, "id"},
		},
		{
			"update multiple predicates",
			sessions.update(sessionValues{sessions.revokedAt: now}).where(isNull(sessions.revokedAt), eq(sessions.userID, "user")),
			`UPDATE "vgl"."sessions" SET "revoked_at" = $1 WHERE "revoked_at" IS NULL AND "user_id" = $2`,
			[]any{now, "user"},
		},
		{
			"delete by expiry",
			recoveryTokens.delete().where(lessOrEqual(recoveryTokens.expiresAt, now)),
			`DELETE FROM "vgl"."recovery_tokens" WHERE "expires_at" <= $1`,
			[]any{now},
		},
		{
			"select grants columns",
			grants.selectColumns(),
			`SELECT "user_id", "roles", "permissions" FROM "vgl"."grants"`,
			nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for range 10 {
				sql, args, err := tt.query.build()
				if err != nil {
					t.Fatal(err)
				}
				if sql != tt.sql || !slices.Equal(args, tt.args) {
					t.Fatalf("got %q %v, want %q %v", sql, args, tt.sql, tt.args)
				}
			}
		})
	}
}

func TestComposerArrayPredicate(t *testing.T) {
	roles := []string{"admin", "editor"}
	sql, args, err := rolePermissions.selectColumns(rolePermissions.permissions).
		where(equalsAny(rolePermissions.role, roles)).build()
	if err != nil {
		t.Fatal(err)
	}
	if sql != `SELECT "permissions" FROM "vgl"."role_permissions" WHERE "role" = ANY($1)` || len(args) != 1 {
		t.Fatalf("unexpected SQL or arguments: %q %v", sql, args)
	}
	if got, ok := args[0].([]string); !ok || !slices.Equal(got, roles) {
		t.Fatalf("unexpected array argument: %v", args[0])
	}
}

func TestComposerValidation(t *testing.T) {
	unknown := column[accountTag]{"unknown"}
	var zero column[accountTag]
	tests := []struct {
		name  string
		query builder
		error string
	}{
		{"unknown select column", accounts.selectColumns(unknown), "unknown column"},
		{"zero column", accounts.selectColumns(zero), "unknown column"},
		{"duplicate select column", accounts.selectColumns(accounts.id, accounts.id), "duplicate SELECT column"},
		{"unknown insert column", accounts.insert(accountValues{unknown: "value"}), "unknown column"},
		{"unknown update column", accounts.update(accountValues{unknown: "value"}).where(eq(accounts.id, "id")), "unknown column"},
		{"unknown predicate column", accounts.selectColumns().where(eq(unknown, "value")), "unknown column"},
		{"empty insert", accounts.insert(nil), "requires values"},
		{"empty update", accounts.update(accountValues{}).where(eq(accounts.id, "id")), "requires values"},
		{"update without where", accounts.update(accountValues{accounts.disabled: true}), "requires WHERE"},
		{"delete without where", accounts.delete().where(), "requires WHERE"},
		{"insert with where", accounts.insert(accountValues{accounts.id: "id"}).where(eq(accounts.id, "id")), "does not support WHERE"},
		{"unknown operator", accounts.selectColumns().where(expression[accountTag]{accounts.id, operator(255), "id"}), "unsupported WHERE operator"},
		{"zero operator", accounts.selectColumns().where(expression[accountTag]{accounts.id, 0, "id"}), "unsupported WHERE operator"},
		{"null with value", accounts.selectColumns().where(expression[accountTag]{accounts.email, null, "value"}), "IS NULL does not accept a value"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sql, args, err := tt.query.build()
			if err == nil || !strings.Contains(err.Error(), tt.error) || sql != "" || len(args) != 0 {
				t.Fatalf("got %q %v %v, want error containing %q", sql, args, err, tt.error)
			}
		})
	}
}

func TestComposerWhereCanBeReused(t *testing.T) {
	base := accounts.selectColumns(accounts.id).where(eq(accounts.disabled, false))
	first := base.where(eq(accounts.email, "first"))
	second := base.where(eq(accounts.username, "second"))
	for _, test := range []struct {
		query builder
		sql   string
		args  []any
	}{
		{base, `SELECT "id" FROM "vgl"."accounts" WHERE "disabled" = $1`, []any{false}},
		{first, `SELECT "id" FROM "vgl"."accounts" WHERE "disabled" = $1 AND "email" = $2`, []any{false, "first"}},
		{second, `SELECT "id" FROM "vgl"."accounts" WHERE "disabled" = $1 AND "username" = $2`, []any{false, "second"}},
	} {
		sql, args, err := test.query.build()
		if err != nil || sql != test.sql || !slices.Equal(args, test.args) {
			t.Fatalf("got %q %v %v, want %q %v", sql, args, err, test.sql, test.args)
		}
	}
}
