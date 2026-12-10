package sdk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/BladiCreator/go-modular-auth/adapter"
)

var (
	// ErrAdapterNotConfigured is returned when attempting to access the database without an active adapter.
	ErrAdapterNotConfigured = errors.New("sdk db: adapter not configured")
)

// DB is the database access client exposed to plugin modules.
type DB struct {
	adapter adapter.Adapter
}

// Adapter returns the underlying generic storage adapter.
func (db *DB) Adapter() adapter.Adapter {
	if db == nil {
		return nil
	}
	return db.adapter
}

// Repository provides a strongly typed generic data access contract over a specific model.
type Repository[T any] struct {
	adapter   adapter.Adapter
	modelName string
}

// Model returns a typed Repository for the specified model using the plugin context.
//
// Usage:
//
//	repo := sdk.Model[FactorRecord](ctx, "two_factors")
//	record, err := repo.FindOne(ctx, adapter.Eq("user_id", uid))
func Model[T any](c *Context, modelName string) *Repository[T] {
	if c == nil {
		return &Repository[T]{modelName: modelName}
	}
	return &Repository[T]{
		adapter:   c.Adapter(),
		modelName: modelName,
	}
}

// For creates a typed Repository from a DB instance.
func For[T any](db *DB, modelName string) *Repository[T] {
	if db == nil {
		return &Repository[T]{modelName: modelName}
	}
	return &Repository[T]{
		adapter:   db.adapter,
		modelName: modelName,
	}
}

// FromAdapter creates a typed Repository directly from an adapter (e.g. inside a transaction).
func FromAdapter[T any](a adapter.Adapter, modelName string) *Repository[T] {
	return &Repository[T]{
		adapter:   a,
		modelName: modelName,
	}
}

// Create inserts a typed entity into the model.
func (r *Repository[T]) Create(ctx context.Context, entity *T) error {
	if r.adapter == nil {
		return ErrAdapterNotConfigured
	}
	m, err := toMap(entity)
	if err != nil {
		return err
	}
	res, err := r.adapter.Create(ctx, r.modelName, m)
	if err != nil {
		return err
	}
	return fromMap(res, entity)
}

// FindOne returns the first entity matching all given conditions.
func (r *Repository[T]) FindOne(ctx context.Context, where ...adapter.Condition) (*T, error) {
	if r.adapter == nil {
		return nil, ErrAdapterNotConfigured
	}
	row, err := r.adapter.FindOne(ctx, r.modelName, where)
	if err != nil {
		return nil, err
	}
	var entity T
	if err := fromMap(row, &entity); err != nil {
		return nil, err
	}
	return &entity, nil
}

// FindMany returns all entities matching the query.
func (r *Repository[T]) FindMany(ctx context.Context, q adapter.Query) ([]T, error) {
	if r.adapter == nil {
		return nil, ErrAdapterNotConfigured
	}
	q.Model = r.modelName
	rows, err := r.adapter.FindMany(ctx, q)
	if err != nil {
		return nil, err
	}
	return decodeRows[T](rows)
}

// Update modifies matching records in the model.
func (r *Repository[T]) Update(ctx context.Context, where []adapter.Condition, update map[string]any) (int64, error) {
	if r.adapter == nil {
		return 0, ErrAdapterNotConfigured
	}
	return r.adapter.Update(ctx, r.modelName, where, update)
}

// Delete removes matching records from the model.
func (r *Repository[T]) Delete(ctx context.Context, where ...adapter.Condition) (int64, error) {
	if r.adapter == nil {
		return 0, ErrAdapterNotConfigured
	}
	return r.adapter.Delete(ctx, r.modelName, where)
}

// Count returns the count of matching records.
func (r *Repository[T]) Count(ctx context.Context, where ...adapter.Condition) (int64, error) {
	if r.adapter == nil {
		return 0, ErrAdapterNotConfigured
	}
	return r.adapter.Count(ctx, r.modelName, where)
}

// Search performs a full-text search over q.Fields on this repository's model.
// When the underlying adapter implements adapter.Searcher, Search delegates directly
// to the native full-text engine. Otherwise it transparently falls back to FindMany
// with case-insensitive multi-token substring matching across q.Fields plus Offset
// and Limit pagination.
func (r *Repository[T]) Search(ctx context.Context, q adapter.SearchQuery) ([]T, error) {
	if r.adapter == nil {
		return nil, ErrAdapterNotConfigured
	}
	fields, err := normalizeSearchFields(q.Fields)
	if err != nil {
		return nil, err
	}

	q.Model = r.modelName
	q.Fields = fields
	if searcher, ok := r.adapter.(adapter.Searcher); ok {
		rows, err := searcher.Search(ctx, q)
		if err != nil {
			return nil, err
		}
		return decodeRows[T](rows)
	}

	rows, err := r.adapter.FindMany(ctx, adapter.Query{
		Model: r.modelName,
		Where: q.Where,
	})
	if err != nil {
		return nil, err
	}

	filtered := rows
	if trimmed := strings.TrimSpace(q.Query); trimmed != "" {
		tokens := strings.Fields(strings.ToLower(trimmed))
		filtered = make([]map[string]any, 0, len(rows))
		for _, row := range rows {
			if rowMatchesTokens(row, fields, tokens) {
				filtered = append(filtered, row)
			}
		}
	}

	if q.Offset > 0 {
		if q.Offset >= len(filtered) {
			return []T{}, nil
		}
		filtered = filtered[q.Offset:]
	}
	if q.Limit > 0 && q.Limit < len(filtered) {
		filtered = filtered[:q.Limit]
	}

	return decodeRows[T](filtered)
}

func normalizeSearchFields(fields []string) ([]string, error) {
	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		trimmed := strings.TrimSpace(f)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("sdk db: search requires at least one non-empty field")
	}
	return out, nil
}

func decodeRows[T any](rows []map[string]any) ([]T, error) {
	results := make([]T, len(rows))
	for i, row := range rows {
		if err := fromMap(row, &results[i]); err != nil {
			return nil, err
		}
	}
	return results, nil
}

func rowMatchesTokens(row map[string]any, fields, tokens []string) bool {
	if len(tokens) == 0 {
		return true
	}
	fieldVals := make([]string, 0, len(fields))
	for _, field := range fields {
		raw, ok := row[field]
		if !ok {
			continue
		}
		if s, ok := raw.(string); ok {
			fieldVals = append(fieldVals, strings.ToLower(s))
		}
	}
	for _, tok := range tokens {
		matched := false
		for _, val := range fieldVals {
			if strings.Contains(val, tok) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func toMap(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func fromMap(m map[string]any, v any) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
