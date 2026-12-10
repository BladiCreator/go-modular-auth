// Package surrealdb provides a SurrealDB implementation of adapter.Adapter.
//
// It operates over the compiled schema (Core + Plugins), handling SurrealQL DDL generation,
// parameterized query building, and SurrealDB error mapping.
package surrealdb

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/BladiCreator/go-modular-auth/adapter"
	"github.com/BladiCreator/go-modular-auth/schema"
	surreal "github.com/surrealdb/surrealdb.go"
	"github.com/surrealdb/surrealdb.go/pkg/models"
)

// Adapter is the SurrealDB implementation of adapter.Adapter.
type Adapter struct {
	db                *surreal.DB
	tx                *surreal.Transaction
	schema            *schema.Schema
	schemaless        bool
	disableReferences bool
	mu                sync.RWMutex
}

var _ adapter.Adapter = (*Adapter)(nil)
var _ adapter.SchemaExporter = (*Adapter)(nil)

// New creates a SurrealDB adapter wrapping an established *surreal.DB client.
func New(db *surreal.DB, opts ...Option) *Adapter {
	a := &Adapter{
		db: db,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// NewFromConfig connects to SurrealDB using the given Config and returns an initialized Adapter.
func NewFromConfig(ctx context.Context, cfg Config) (*Adapter, error) {
	db, err := cfg.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return New(
		db,
		WithSchemaless(cfg.Schemaless),
		WithDisableReferences(cfg.DisableReferences),
	), nil
}

// DB returns the underlying SurrealDB client.
func (a *Adapter) DB() *surreal.DB {
	return a.db
}

// Close closes the underlying SurrealDB connection.
func (a *Adapter) Close(ctx context.Context) error {
	if a.db != nil {
		return a.db.Close(ctx)
	}
	return nil
}

// Create inserts a single record into the given model collection.
func (a *Adapter) Create(ctx context.Context, model string, data map[string]any) (map[string]any, error) {
	if data == nil {
		data = make(map[string]any)
	}

	meta := a.resolveModelMeta(model)
	pkVal, hasPK := meta.extractPK(data)

	payload := make(map[string]any, len(data))
	for k, v := range data {
		if meta.isPK(k) {
			continue
		}
		dbCol := meta.resolveDBColumn(k)
		payload[dbCol] = coerceWriteValue(meta, k, v)
	}

	if hasPK {
		if recID, ok := nonEmptyRecordID(meta, pkVal); ok {
			res, err := createRecord[map[string]any](ctx, a, recID, payload)
			if err != nil {
				return nil, a.mapError(err)
			}
			if res == nil {
				return nil, fmt.Errorf("surrealdb: create returned empty result")
			}
			return a.normalizeRow(meta, *res), nil
		}
	}

	rawRes, err := createRecord[any](ctx, a, models.Table(meta.table), payload)
	if err != nil {
		return nil, a.mapError(err)
	}
	if rawRes == nil {
		return nil, fmt.Errorf("surrealdb: create returned empty result")
	}
	row, err := unwrapSingleRowResult(*rawRes, "create")
	if err != nil {
		return nil, err
	}
	return a.normalizeRow(meta, row), nil
}

// FindOne retrieves the first record matching all conditions, or ErrNotFound if none match.
func (a *Adapter) FindOne(ctx context.Context, model string, where []adapter.Condition) (map[string]any, error) {
	meta := a.resolveModelMeta(model)
	if recID, ok := singlePKEqRecordID(meta, where); ok {
		res, err := selectRecord[map[string]any](ctx, a, recID)
		if err != nil {
			return nil, a.mapError(err)
		}
		if res == nil || len(*res) == 0 {
			return nil, adapter.ErrNotFound
		}
		return a.normalizeRow(meta, *res), nil
	}

	q := adapter.Query{
		Model: model,
		Where: where,
		Limit: 1,
	}
	results, err := a.FindMany(ctx, q)
	if err != nil {
		return nil, err
	}
	if len(results) == 0 {
		return nil, adapter.ErrNotFound
	}
	return results[0], nil
}

// FindMany retrieves all records matching query conditions, supporting sorting and pagination.
func (a *Adapter) FindMany(ctx context.Context, q adapter.Query) ([]map[string]any, error) {
	return a.findManyWithFetch(ctx, q, nil)
}

func (a *Adapter) findManyWithFetch(ctx context.Context, q adapter.Query, fetchFields []string) ([]map[string]any, error) {
	meta := a.resolveModelMeta(q.Model)

	sb := strings.Builder{}
	sb.WriteString("SELECT * FROM ")
	sb.WriteString(meta.table)

	vars := make(map[string]any)
	if len(q.Where) > 0 {
		whereClause, whereVars := buildWhere(meta, q.Where)
		sb.WriteString(" WHERE ")
		sb.WriteString(whereClause)
		for k, v := range whereVars {
			vars[k] = v
		}
	}

	if q.SortBy != "" {
		sb.WriteString(" ORDER BY ")
		sb.WriteString(quoteField(meta.resolveDBColumn(q.SortBy)))
		if q.Desc {
			sb.WriteString(" DESC")
		} else {
			sb.WriteString(" ASC")
		}
	}

	if q.Limit > 0 {
		sb.WriteString(fmt.Sprintf(" LIMIT %d", q.Limit))
	}
	if q.Offset > 0 {
		sb.WriteString(fmt.Sprintf(" START %d", q.Offset))
	}
	if len(fetchFields) > 0 {
		if fetchClause := a.formatFetchClause(meta, fetchFields); fetchClause != "" {
			sb.WriteString(" FETCH ")
			sb.WriteString(fetchClause)
		}
	}

	res, err := query[[]map[string]any](ctx, a, sb.String(), vars)
	if err != nil {
		return nil, a.mapError(err)
	}
	if res == nil || len(*res) == 0 {
		return []map[string]any{}, nil
	}

	first := (*res)[0]
	if first.Error != nil {
		return nil, a.mapError(first.Error)
	}

	rows := first.Result
	out := make([]map[string]any, len(rows))
	for i, r := range rows {
		out[i] = a.normalizeRow(meta, r)
	}
	return out, nil
}

// Update modifies records matching the conditions and returns the number of rows affected.
func (a *Adapter) Update(ctx context.Context, model string, where []adapter.Condition, update map[string]any) (int64, error) {
	if len(update) == 0 {
		return 0, nil
	}

	meta := a.resolveModelMeta(model)
	updatePayload := make(map[string]any, len(update))
	for k, v := range update {
		if meta.isPK(k) {
			continue
		}
		dbCol := meta.resolveDBColumn(k)
		updatePayload[dbCol] = coerceWriteValue(meta, k, v)
	}
	if len(updatePayload) == 0 {
		return 0, nil
	}

	if recID, ok := singlePKEqRecordID(meta, where); ok {
		vars := map[string]any{
			"target_id":      recID,
			"update_content": updatePayload,
		}
		return a.execSingleMutationCount(ctx, "UPDATE ONLY $target_id MERGE $update_content RETURN id;", vars)
	}

	sb := strings.Builder{}
	sb.WriteString("UPDATE ")
	sb.WriteString(meta.table)
	sb.WriteString(" MERGE $update_content")

	vars := make(map[string]any)
	vars["update_content"] = updatePayload

	if len(where) > 0 {
		whereClause, whereVars := buildWhere(meta, where)
		sb.WriteString(" WHERE ")
		sb.WriteString(whereClause)
		for k, v := range whereVars {
			vars[k] = v
		}
	}
	sb.WriteString(" RETURN id;")

	return a.execMultiMutationCount(ctx, sb.String(), vars)
}

// Delete removes records matching the conditions and returns the number of rows affected.
func (a *Adapter) Delete(ctx context.Context, model string, where []adapter.Condition) (int64, error) {
	meta := a.resolveModelMeta(model)

	if recID, ok := singlePKEqRecordID(meta, where); ok {
		vars := map[string]any{
			"target_id": recID,
		}
		return a.execSingleMutationCount(ctx, "DELETE ONLY $target_id RETURN BEFORE;", vars)
	}

	sb := strings.Builder{}
	sb.WriteString("DELETE FROM ")
	sb.WriteString(meta.table)

	vars := make(map[string]any)
	if len(where) > 0 {
		whereClause, whereVars := buildWhere(meta, where)
		sb.WriteString(" WHERE ")
		sb.WriteString(whereClause)
		for k, v := range whereVars {
			vars[k] = v
		}
	}
	sb.WriteString(" RETURN $before.id AS id;")

	return a.execMultiMutationCount(ctx, sb.String(), vars)
}

func (a *Adapter) execSingleMutationCount(ctx context.Context, sql string, vars map[string]any) (int64, error) {
	res, err := query[map[string]any](ctx, a, sql, vars)
	if err != nil {
		mapped := a.mapError(err)
		if errors.Is(mapped, adapter.ErrNotFound) {
			return 0, nil
		}
		return 0, mapped
	}
	if res == nil || len(*res) == 0 {
		return 0, nil
	}
	first := (*res)[0]
	if first.Error != nil {
		mapped := a.mapError(first.Error)
		if errors.Is(mapped, adapter.ErrNotFound) {
			return 0, nil
		}
		return 0, mapped
	}
	if len(first.Result) == 0 {
		return 0, nil
	}
	return 1, nil
}

func (a *Adapter) execMultiMutationCount(ctx context.Context, sql string, vars map[string]any) (int64, error) {
	res, err := query[[]map[string]any](ctx, a, sql, vars)
	if err != nil {
		mapped := a.mapError(err)
		if errors.Is(mapped, adapter.ErrNotFound) {
			return 0, nil
		}
		return 0, mapped
	}
	if res == nil || len(*res) == 0 {
		return 0, nil
	}
	first := (*res)[0]
	if first.Error != nil {
		mapped := a.mapError(first.Error)
		if errors.Is(mapped, adapter.ErrNotFound) {
			return 0, nil
		}
		return 0, mapped
	}
	return int64(len(first.Result)), nil
}

// Count returns the number of records matching the given conditions.
func (a *Adapter) Count(ctx context.Context, model string, where []adapter.Condition) (int64, error) {
	meta := a.resolveModelMeta(model)

	sb := strings.Builder{}
	sb.WriteString("SELECT count() FROM ")
	sb.WriteString(meta.table)

	vars := make(map[string]any)
	if len(where) > 0 {
		whereClause, whereVars := buildWhere(meta, where)
		sb.WriteString(" WHERE ")
		sb.WriteString(whereClause)
		for k, v := range whereVars {
			vars[k] = v
		}
	}
	sb.WriteString(" GROUP ALL;")

	res, err := query[[]map[string]any](ctx, a, sb.String(), vars)
	if err != nil {
		mapped := a.mapError(err)
		if errors.Is(mapped, adapter.ErrNotFound) {
			return 0, nil
		}
		return 0, mapped
	}
	if res == nil || len(*res) == 0 {
		return 0, nil
	}

	first := (*res)[0]
	if first.Error != nil {
		mapped := a.mapError(first.Error)
		if errors.Is(mapped, adapter.ErrNotFound) {
			return 0, nil
		}
		return 0, mapped
	}

	if len(first.Result) == 0 {
		return 0, nil
	}

	rawCount, ok := first.Result[0]["count"]
	if !ok {
		return 0, nil
	}
	return toCountInt64(rawCount), nil
}

type txCtxKey struct{}

type txContextEntry struct {
	db *surreal.DB
	tx *surreal.Transaction
}

func txFromContext(ctx context.Context, db *surreal.DB) *surreal.Transaction {
	if ctx == nil || db == nil {
		return nil
	}
	entry, ok := ctx.Value(txCtxKey{}).(txContextEntry)
	if !ok || entry.db != db {
		return nil
	}
	return entry.tx
}

func activeTx(ctx context.Context, a *Adapter) *surreal.Transaction {
	if a == nil {
		return nil
	}
	if a.tx != nil {
		return a.tx
	}
	return txFromContext(ctx, a.db)
}

// Transaction executes fn atomically within a SurrealDB transaction.
// Nested transactions join the active outer transaction via either the Adapter receiver or ctx.
func (a *Adapter) Transaction(ctx context.Context, fn func(ctx context.Context, tx adapter.Adapter) error) error {
	if existingTx := activeTx(ctx, a); existingTx != nil {
		joinedCtx := ctx
		if txFromContext(ctx, a.db) != existingTx {
			joinedCtx = context.WithValue(ctx, txCtxKey{}, txContextEntry{db: a.db, tx: existingTx})
		}
		joinedAdapter := a
		if a.tx != existingTx {
			a.mu.RLock()
			joinedAdapter = &Adapter{
				db:                a.db,
				tx:                existingTx,
				schema:            a.schema,
				schemaless:        a.schemaless,
				disableReferences: a.disableReferences,
			}
			a.mu.RUnlock()
		}
		return fn(joinedCtx, joinedAdapter)
	}

	if a.db == nil {
		return fmt.Errorf("surrealdb: database connection is nil")
	}

	tx, err := a.db.Begin(ctx)
	if err != nil {
		return a.mapError(err)
	}

	defer func() {
		if !tx.IsClosed() {
			_ = tx.Cancel(context.WithoutCancel(ctx))
		}
	}()

	a.mu.RLock()
	txAdapter := &Adapter{
		db:                a.db,
		tx:                tx,
		schema:            a.schema,
		schemaless:        a.schemaless,
		disableReferences: a.disableReferences,
	}
	a.mu.RUnlock()

	txCtx := context.WithValue(ctx, txCtxKey{}, txContextEntry{db: a.db, tx: tx})
	if err := fn(txCtx, txAdapter); err != nil {
		_ = tx.Cancel(context.WithoutCancel(ctx))
		return a.mapError(err)
	}

	if err := tx.Commit(ctx); err != nil {
		return a.mapError(err)
	}

	return nil
}

func (a *Adapter) mapError(err error) error {
	return MapError(err)
}

func query[T any](ctx context.Context, a *Adapter, sql string, vars map[string]any) (*[]surreal.QueryResult[T], error) {
	if tx := activeTx(ctx, a); tx != nil {
		return surreal.Query[T](ctx, tx, sql, vars)
	}
	if a.db == nil {
		return nil, fmt.Errorf("surrealdb: database connection is nil")
	}
	return surreal.Query[T](ctx, a.db, sql, vars)
}

func createRecord[T any, TWhat surreal.TableOrRecord](ctx context.Context, a *Adapter, what TWhat, data any) (*T, error) {
	if tx := activeTx(ctx, a); tx != nil {
		return surreal.Create[T](ctx, tx, what, data)
	}
	if a.db == nil {
		return nil, fmt.Errorf("surrealdb: database connection is nil")
	}
	return surreal.Create[T](ctx, a.db, what, data)
}

func selectRecord[T any, TWhat surreal.TableOrRecord](ctx context.Context, a *Adapter, what TWhat) (*T, error) {
	if tx := activeTx(ctx, a); tx != nil {
		return surreal.Select[T](ctx, tx, what)
	}
	if a.db == nil {
		return nil, fmt.Errorf("surrealdb: database connection is nil")
	}
	return surreal.Select[T](ctx, a.db, what)
}

func upsertRecord[T any, TWhat surreal.TableOrRecord](ctx context.Context, a *Adapter, what TWhat, data any) (*T, error) {
	if tx := activeTx(ctx, a); tx != nil {
		return surreal.Upsert[T](ctx, tx, what, data)
	}
	if a.db == nil {
		return nil, fmt.Errorf("surrealdb: database connection is nil")
	}
	return surreal.Upsert[T](ctx, a.db, what, data)
}
