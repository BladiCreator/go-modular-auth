package surrealdb

import (
	"context"
	"fmt"
	"strings"

	"github.com/BladiCreator/go-modular-auth/adapter"
	"github.com/BladiCreator/go-modular-auth/schema"
	"github.com/surrealdb/surrealdb.go/pkg/models"
)

var (
	_ adapter.Searcher    = (*Adapter)(nil)
	_ adapter.RawExecutor = (*Adapter)(nil)
)

// Upsert creates or replaces a record in the given model using SurrealDB's native
// upsert RPC. When data includes the model's primary key, Upsert targets the exact
// models.RecordID directly in O(1); otherwise it targets the resolved table.
//
// Upsert participates in active Adapter or context-propagated transactions and
// applies the same schema field mapping and CBOR type coercion as Create.
func (a *Adapter) Upsert(ctx context.Context, model string, data map[string]any) (map[string]any, error) {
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
			res, err := upsertRecord[map[string]any](ctx, a, recID, payload)
			if err != nil {
				return nil, a.mapError(err)
			}
			if res == nil {
				return nil, fmt.Errorf("surrealdb: upsert returned empty result")
			}
			return a.normalizeRow(meta, *res), nil
		}
	}

	rawRes, err := upsertRecord[any](ctx, a, models.Table(meta.table), payload)
	if err != nil {
		return nil, a.mapError(err)
	}
	if rawRes == nil {
		return nil, fmt.Errorf("surrealdb: upsert returned empty result")
	}
	row, err := unwrapSingleRowResult(*rawRes, "upsert")
	if err != nil {
		return nil, err
	}
	return a.normalizeRow(meta, row), nil
}

// FindOneFetch retrieves a single record matching where and resolves the specified
// record-link fields in a single roundtrip using SurrealQL's FETCH clause.
//
// When where is a single primary-key equality condition, FindOneFetch queries the
// target RecordID directly without a table scan. Fetched nested records are
// recursively normalized according to their target model schemas.
// Returns adapter.ErrNotFound if no record matches.
func (a *Adapter) FindOneFetch(
	ctx context.Context,
	model string,
	where []adapter.Condition,
	fetchFields ...string,
) (map[string]any, error) {
	meta := a.resolveModelMeta(model)
	fetchClause := a.formatFetchClause(meta, fetchFields)
	if fetchClause == "" {
		return a.FindOne(ctx, model, where)
	}

	if recID, ok := singlePKEqRecordID(meta, where); ok {
		sql := fmt.Sprintf("SELECT * FROM $target_id FETCH %s;", fetchClause)
		vars := map[string]any{
			"target_id": recID,
		}
		res, err := query[[]map[string]any](ctx, a, sql, vars)
		if err != nil {
			return nil, a.mapError(err)
		}
		if res == nil || len(*res) == 0 {
			return nil, adapter.ErrNotFound
		}
		first := (*res)[0]
		if first.Error != nil {
			return nil, a.mapError(first.Error)
		}
		if len(first.Result) == 0 {
			return nil, adapter.ErrNotFound
		}
		return a.normalizeRow(meta, first.Result[0]), nil
	}

	rows, err := a.FindManyFetch(ctx, adapter.Query{
		Model: model,
		Where: where,
		Limit: 1,
	}, fetchFields...)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, adapter.ErrNotFound
	}
	return rows[0], nil
}

// FindManyFetch executes q and resolves the specified record-link fields in a
// single SurrealQL query using FETCH. Logical field names (including dotted
// multi-hop paths such as "org.owner") are mapped to their effective database
// column names, and fetched nested records are recursively normalized.
func (a *Adapter) FindManyFetch(
	ctx context.Context,
	q adapter.Query,
	fetchFields ...string,
) ([]map[string]any, error) {
	return a.findManyWithFetch(ctx, q, fetchFields)
}

func (a *Adapter) formatFetchClause(meta modelMeta, fetchFields []string) string {
	resolved := make([]string, 0, len(fetchFields))
	for _, rawField := range fetchFields {
		trimmed := strings.TrimSpace(rawField)
		if trimmed == "" {
			continue
		}
		resolved = append(resolved, a.resolveFetchPath(meta, trimmed))
	}
	return strings.Join(resolved, ", ")
}

func (a *Adapter) resolveFetchPath(meta modelMeta, path string) string {
	segments := strings.Split(path, ".")
	quoted := make([]string, len(segments))
	curMeta := meta
	for i, seg := range segments {
		dbCol := curMeta.resolveDBColumn(seg)
		quoted[i] = quoteField(dbCol)
		if f, ok := curMeta.lookupField(seg); ok && f.References != nil {
			curMeta = a.resolveModelMeta(f.References.Model)
		} else {
			curMeta = modelMeta{}
		}
	}
	return strings.Join(quoted, ".")
}

// Search executes a full-text search query over the target model's fields.
// When all requested fields are covered by IndexFullText definitions on the model,
// Search generates SurrealDB BM25 match predicates ordered by combined search::score DESC
// and strips the internal score alias before returning. Otherwise it falls back to
// null-safe case-insensitive string::contains matching. Blank queries delegate to FindMany.
func (a *Adapter) Search(ctx context.Context, q adapter.SearchQuery) ([]map[string]any, error) {
	fields, err := normalizeSearchFields(q.Fields)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(q.Query) == "" {
		return a.FindMany(ctx, adapter.Query{
			Model:  q.Model,
			Where:  q.Where,
			Limit:  q.Limit,
			Offset: q.Offset,
		})
	}

	meta := a.resolveModelMeta(q.Model)
	cols := make([]string, 0, len(fields))
	seenCols := make(map[string]struct{}, len(fields))
	allFullText := true
	for _, f := range fields {
		dbCol := meta.resolveDBColumn(f)
		if _, dup := seenCols[dbCol]; dup {
			continue
		}
		seenCols[dbCol] = struct{}{}
		cols = append(cols, dbCol)
		if !meta.hasFullText(dbCol) {
			allFullText = false
		}
	}

	vars := map[string]any{
		"search_q": strings.TrimSpace(q.Query),
	}

	var sb strings.Builder
	if allFullText {
		scoreTerms := make([]string, len(cols))
		matchPreds := make([]string, len(cols))
		for i, col := range cols {
			scoreTerms[i] = fmt.Sprintf("(search::score(%d) ?? 0)", i)
			matchPreds[i] = fmt.Sprintf("%s @%d@ $search_q", quoteField(col), i)
		}
		scoreExpr := scoreTerms[0]
		if len(scoreTerms) > 1 {
			scoreExpr = "(" + strings.Join(scoreTerms, " + ") + ")"
		}
		sb.WriteString("SELECT *, ")
		sb.WriteString(scoreExpr)
		sb.WriteString(" AS ")
		sb.WriteString(searchScoreAlias)
		sb.WriteString(" FROM ")
		sb.WriteString(meta.table)
		sb.WriteString(" WHERE (")
		sb.WriteString(strings.Join(matchPreds, " OR "))
		sb.WriteByte(')')
	} else {
		fallbackPreds := make([]string, len(cols))
		for i, col := range cols {
			qCol := quoteField(col)
			fallbackPreds[i] = fmt.Sprintf(
				"(%s != NULL AND %s != NONE AND string::contains(string::lowercase(%s), string::lowercase($search_q)))",
				qCol, qCol, qCol,
			)
		}
		sb.WriteString("SELECT * FROM ")
		sb.WriteString(meta.table)
		sb.WriteString(" WHERE (")
		sb.WriteString(strings.Join(fallbackPreds, " OR "))
		sb.WriteByte(')')
	}

	if len(q.Where) > 0 {
		whereClause, whereVars := buildWhere(meta, q.Where)
		sb.WriteString(" AND ")
		sb.WriteString(whereClause)
		for k, v := range whereVars {
			vars[k] = v
		}
	}

	if allFullText {
		sb.WriteString(" ORDER BY ")
		sb.WriteString(searchScoreAlias)
		sb.WriteString(" DESC")
	}
	if q.Limit > 0 {
		sb.WriteString(fmt.Sprintf(" LIMIT %d", q.Limit))
	}
	if q.Offset > 0 {
		sb.WriteString(fmt.Sprintf(" START %d", q.Offset))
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
		normalized := a.normalizeRow(meta, r)
		delete(normalized, searchScoreAlias)
		out[i] = normalized
	}
	return out, nil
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
		return nil, fmt.Errorf("surrealdb: search requires at least one non-empty field")
	}
	return out, nil
}

// Engine returns the canonical dialect identifier for SurrealDB.
func (a *Adapter) Engine() string {
	return schema.DialectSurrealDB
}

// QueryRaw executes a parameterized SurrealQL query using active transaction state
// (a.tx or context-propagated transaction) and returns normalized rows from the final
// statement result.
func (a *Adapter) QueryRaw(ctx context.Context, surql string, vars map[string]any) ([]map[string]any, error) {
	if strings.TrimSpace(surql) == "" {
		return nil, fmt.Errorf("surrealdb: raw query cannot be empty")
	}

	res, err := query[any](ctx, a, surql, vars)
	if err != nil {
		return nil, a.mapError(err)
	}
	if res == nil || len(*res) == 0 {
		return []map[string]any{}, nil
	}

	for _, stmtRes := range *res {
		if stmtRes.Error != nil {
			return nil, a.mapError(stmtRes.Error)
		}
	}

	finalResult := (*res)[len(*res)-1].Result
	return normalizeRawQueryResult(finalResult), nil
}
