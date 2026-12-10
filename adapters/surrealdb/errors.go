package surrealdb

import (
	"errors"
	"strings"

	"github.com/BladiCreator/go-modular-auth/adapter"
	"github.com/surrealdb/surrealdb.go/pkg/connection"
)

// MapError translates SurrealDB driver and server errors into canonical adapter errors.
func MapError(err error) error {
	if err == nil {
		return nil
	}
	if seNil, ok := err.(*connection.ServerError); ok && seNil == nil {
		return nil
	}

	var seVal connection.ServerError
	if errors.As(err, &seVal) {
		for cur := &seVal; cur != nil; cur = cur.Cause {
			if mapped := mapServerErrorKind(cur.Kind); mapped != nil {
				return mapped
			}
			if connection.IsNotFound(cur) {
				return adapter.ErrNotFound
			}
			if connection.IsTransactionConflict(cur) {
				return adapter.ErrConflict
			}
		}
		// Upstream connection.ServerError.Unwrap() returns a typed-nil (*ServerError)(nil)
		// interface when Cause == nil, which panics in stdlib errors.Is; skip errors.Is here.
	} else {
		if errors.Is(err, adapter.ErrNotFound) {
			return adapter.ErrNotFound
		}
		if errors.Is(err, adapter.ErrConflict) {
			return adapter.ErrConflict
		}
	}

	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "already exists") ||
		strings.Contains(msg, "already contains") ||
		strings.Contains(msg, "record conflict") ||
		strings.Contains(msg, "unique index") ||
		strings.Contains(msg, "duplicate") {
		return adapter.ErrConflict
	}
	if strings.Contains(msg, "not found") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "expected a single result output when using the only keyword") {
		return adapter.ErrNotFound
	}

	return err
}

func mapServerErrorKind(kind string) error {
	switch kind {
	case connection.KindAlreadyExists:
		return adapter.ErrConflict
	case connection.KindNotFound:
		return adapter.ErrNotFound
	default:
		return nil
	}
}
