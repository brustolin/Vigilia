package postgresql

import (
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// T identifies the table that owns a column. Different tables have different
// marker types, so their columns and expressions cannot be mixed.
type column[T any] struct {
	name string
}

type table[T any] struct {
	name    string
	columns []column[T]
}

type values[T any] map[column[T]]any

type operator uint8

const (
	equal operator = iota + 1
	atMost
	null
	anyOf
)

type expression[T any] struct {
	column   column[T]
	operator operator
	value    any
}

func eq[T any](c column[T], value any) expression[T] {
	return expression[T]{c, equal, value}
}

func lessOrEqual[T any](c column[T], value any) expression[T] {
	return expression[T]{c, atMost, value}
}

func isNull[T any](c column[T]) expression[T] {
	return expression[T]{c, null, nil}
}

func equalsAny[T any](c column[T], value any) expression[T] {
	return expression[T]{c, anyOf, value}
}

type operation string

const (
	selectRows operation = "SELECT"
	insertRows operation = "INSERT"
	updateRows operation = "UPDATE"
	deleteRows operation = "DELETE"
)

type query[T any] struct {
	table      table[T]
	operation  operation
	columns    []column[T]
	values     values[T]
	predicates []expression[T]
}

func (t table[T]) selectColumns(columns ...column[T]) query[T] {
	return query[T]{table: t, operation: selectRows, columns: columns}
}

func (t table[T]) insert(values values[T]) query[T] {
	return query[T]{table: t, operation: insertRows, values: values}
}

func (t table[T]) update(values values[T]) query[T] {
	return query[T]{table: t, operation: updateRows, values: values}
}

func (t table[T]) delete() query[T] {
	return query[T]{table: t, operation: deleteRows}
}

func (q query[T]) where(expressions ...expression[T]) query[T] {
	q.predicates = slices.Concat(q.predicates, expressions)
	return q
}

func (t table[T]) validateColumn(c column[T]) error {
	if c.name == "" || !slices.Contains(t.columns, c) {
		return fmt.Errorf("unknown column %q on table %q", c.name, t.name)
	}
	return nil
}

func (c column[T]) sql() string {
	return pgx.Identifier{c.name}.Sanitize()
}

// build composes a statement and its arguments without executing it.
func (q query[T]) build() (string, []any, error) {
	if q.table.name == "" || len(q.table.columns) == 0 {
		return "", nil, fmt.Errorf("query requires a table definition")
	}
	if (q.operation == updateRows || q.operation == deleteRows) && len(q.predicates) == 0 {
		return "", nil, fmt.Errorf("%s requires WHERE", q.operation)
	}
	if q.operation == insertRows && len(q.predicates) != 0 {
		return "", nil, fmt.Errorf("INSERT does not support WHERE")
	}

	tableName := pgx.Identifier{"vgl", q.table.name}.Sanitize()
	var args []any
	bind := func(value any) string {
		args = append(args, value)
		return fmt.Sprintf("$%d", len(args))
	}

	var sql string
	switch q.operation {
	case selectRows:
		columns := q.columns
		if len(columns) == 0 {
			columns = q.table.columns
		}
		var names []string
		for _, c := range columns {
			if err := q.table.validateColumn(c); err != nil {
				return "", nil, err
			}
			if slices.Contains(names, c.sql()) {
				return "", nil, fmt.Errorf("duplicate SELECT column %q", c.name)
			}
			names = append(names, c.sql())
		}
		sql = "SELECT " + strings.Join(names, ", ") + " FROM " + tableName
	case insertRows, updateRows:
		if len(q.values) == 0 {
			return "", nil, fmt.Errorf("%s requires values", q.operation)
		}
		for c := range q.values {
			if err := q.table.validateColumn(c); err != nil {
				return "", nil, err
			}
		}
		var names, placeholders, assignments []string
		// Iterate the table's columns to keep argument order deterministic.
		for _, c := range q.table.columns {
			value, ok := q.values[c]
			if !ok {
				continue
			}
			name, placeholder := c.sql(), bind(value)
			names = append(names, name)
			placeholders = append(placeholders, placeholder)
			assignments = append(assignments, name+" = "+placeholder)
		}
		if q.operation == insertRows {
			sql = "INSERT INTO " + tableName + " (" + strings.Join(names, ", ") + ") VALUES (" + strings.Join(placeholders, ", ") + ")"
		} else {
			sql = "UPDATE " + tableName + " SET " + strings.Join(assignments, ", ")
		}
	case deleteRows:
		sql = "DELETE FROM " + tableName
	default:
		return "", nil, fmt.Errorf("unsupported query operation %q", q.operation)
	}

	var predicates []string
	for _, e := range q.predicates {
		if err := q.table.validateColumn(e.column); err != nil {
			return "", nil, err
		}
		name := e.column.sql()
		switch e.operator {
		case equal:
			predicates = append(predicates, name+" = "+bind(e.value))
		case atMost:
			predicates = append(predicates, name+" <= "+bind(e.value))
		case null:
			if e.value != nil {
				return "", nil, fmt.Errorf("IS NULL does not accept a value")
			}
			predicates = append(predicates, name+" IS NULL")
		case anyOf:
			predicates = append(predicates, name+" = ANY("+bind(e.value)+")")
		default:
			return "", nil, fmt.Errorf("unsupported WHERE operator %d", e.operator)
		}
	}
	if len(predicates) != 0 {
		sql += " WHERE " + strings.Join(predicates, " AND ")
	}
	return sql, args, nil
}
