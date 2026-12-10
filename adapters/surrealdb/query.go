package surrealdb

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BladiCreator/go-modular-auth/adapter"
	"github.com/BladiCreator/go-modular-auth/schema"
	"github.com/surrealdb/surrealdb.go/pkg/models"
)

func nonEmptyRecordID(meta modelMeta, val any) (models.RecordID, bool) {
	if isNilValue(val) {
		return models.RecordID{}, false
	}
	unwrapped := derefValue(val)
	if isNilValue(unwrapped) {
		return models.RecordID{}, false
	}
	if meta.pkType == schema.TypeInt64 {
		unwrapped = coerceInt64(unwrapped)
	}
	rec, ok := toRecordID(meta.table, unwrapped).(models.RecordID)
	if !ok || rec.ID == nil || rec.ID == "" {
		return models.RecordID{}, false
	}
	return rec, true
}

func singlePKEqRecordID(meta modelMeta, where []adapter.Condition) (models.RecordID, bool) {
	if len(where) != 1 || where[0].Operator != adapter.OpEq || !meta.isPK(where[0].Field) {
		return models.RecordID{}, false
	}
	return nonEmptyRecordID(meta, where[0].Value)
}

func unwrapSingleRowResult(raw any, op string) (map[string]any, error) {
	if raw == nil {
		return nil, fmt.Errorf("surrealdb: %s returned empty result", op)
	}
	if row, ok := asStringKeyMap(raw); ok {
		return row, nil
	}
	switch slice := raw.(type) {
	case []map[string]any:
		if len(slice) == 0 {
			return nil, fmt.Errorf("surrealdb: %s returned empty result", op)
		}
		return slice[0], nil
	case []any:
		if len(slice) == 0 {
			return nil, fmt.Errorf("surrealdb: %s returned empty result", op)
		}
		if row, ok := asStringKeyMap(slice[0]); ok {
			return row, nil
		}
	}
	return nil, fmt.Errorf("surrealdb: %s returned unexpected result type %T", op, raw)
}

func buildWhere(meta modelMeta, conditions []adapter.Condition) (string, map[string]any) {
	if len(conditions) == 0 {
		return "", nil
	}

	clauses := make([]string, 0, len(conditions))
	vars := make(map[string]any, len(conditions))

	for i, cond := range conditions {
		paramName := fmt.Sprintf("p_%d", i)
		col := quoteField(meta.resolveDBColumn(cond.Field))

		switch cond.Operator {
		case adapter.OpIsNull:
			clauses = append(clauses, fmt.Sprintf("(%s IS NULL OR %s IS NONE)", col, col))
		case adapter.OpIsNotNull:
			clauses = append(clauses, fmt.Sprintf("(%s != NULL AND %s != NONE)", col, col))
		case adapter.OpIn:
			items := flattenInValues(cond.Value)
			if len(items) == 0 {
				clauses = append(clauses, "false")
				continue
			}
			vars[paramName] = coerceWhereSlice(meta, cond.Field, items)
			clauses = append(clauses, fmt.Sprintf("%s IN $%s", col, paramName))
		case adapter.OpLike:
			likeClause, likeParam := buildLikeClause(meta, cond.Field, col, paramName, cond.Value)
			vars[paramName] = likeParam
			clauses = append(clauses, likeClause)
		default:
			vars[paramName] = coerceWhereScalar(meta, cond.Field, cond.Value)
			clauses = append(clauses, fmt.Sprintf("%s %s $%s", col, string(cond.Operator), paramName))
		}
	}

	return strings.Join(clauses, " AND "), vars
}

func flattenInValues(val any) []any {
	if val == nil {
		return []any{}
	}
	switch s := val.(type) {
	case []any:
		if len(s) == 0 {
			return []any{}
		}
		if len(s) == 1 && s[0] != nil {
			if _, isBytes := s[0].([]byte); !isBytes {
				rv := reflect.ValueOf(s[0])
				if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
					out := make([]any, rv.Len())
					for i := range rv.Len() {
						out[i] = rv.Index(i).Interface()
					}
					return out
				}
			}
		}
		return s
	case []string:
		out := make([]any, len(s))
		for i, item := range s {
			out[i] = item
		}
		return out
	case []int:
		out := make([]any, len(s))
		for i, item := range s {
			out[i] = item
		}
		return out
	case []int64:
		out := make([]any, len(s))
		for i, item := range s {
			out[i] = item
		}
		return out
	default:
		if _, isBytes := val.([]byte); !isBytes {
			rv := reflect.ValueOf(val)
			if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
				out := make([]any, rv.Len())
				for i := range rv.Len() {
					out[i] = rv.Index(i).Interface()
				}
				return out
			}
		}
		return []any{val}
	}
}

func coerceWhereSlice(meta modelMeta, field string, items []any) []any {
	out := make([]any, len(items))
	for i, item := range items {
		out[i] = coerceWhereScalar(meta, field, item)
	}
	return out
}

func buildLikeClause(meta modelMeta, field, col, paramName string, val any) (string, any) {
	expr, param := buildRawLikeExpr(col, paramName, val)
	isRequired := meta.isPK(field)
	if !isRequired {
		if f, ok := meta.lookupField(field); ok && f.Required {
			isRequired = true
		}
	}
	if !isRequired {
		expr = fmt.Sprintf("(%s != NULL AND %s != NONE AND %s)", col, col, expr)
	}
	return expr, param
}

func buildRawLikeExpr(col, paramName string, val any) (string, any) {
	pat := fmt.Sprint(val)
	if !strings.Contains(pat, "_") {
		if len(pat) >= 2 && strings.HasPrefix(pat, "%") && strings.HasSuffix(pat, "%") {
			inner := pat[1 : len(pat)-1]
			if !strings.Contains(inner, "%") {
				return fmt.Sprintf("string::contains(%s, $%s)", col, paramName), inner
			}
		}
		if strings.HasSuffix(pat, "%") && !strings.HasPrefix(pat, "%") {
			prefix := pat[:len(pat)-1]
			if !strings.Contains(prefix, "%") {
				return fmt.Sprintf("string::starts_with(%s, $%s)", col, paramName), prefix
			}
		}
		if strings.HasPrefix(pat, "%") && !strings.HasSuffix(pat, "%") {
			suffix := pat[1:]
			if !strings.Contains(suffix, "%") {
				return fmt.Sprintf("string::ends_with(%s, $%s)", col, paramName), suffix
			}
		}
	}

	var rx strings.Builder
	rx.WriteString("(?s)^")
	start := 0
	for i := 0; i < len(pat); i++ {
		if pat[i] == '%' || pat[i] == '_' {
			if i > start {
				rx.WriteString(regexp.QuoteMeta(pat[start:i]))
			}
			if pat[i] == '%' {
				rx.WriteString(".*")
			} else {
				rx.WriteByte('.')
			}
			start = i + 1
		}
	}
	if start < len(pat) {
		rx.WriteString(regexp.QuoteMeta(pat[start:]))
	}
	rx.WriteByte('$')
	return fmt.Sprintf("string::matches(%s, $%s)", col, paramName), rx.String()
}

func quoteField(f string) string {
	if strings.Contains(f, ".") || strings.Contains(f, "->") || strings.HasPrefix(f, "`") {
		return f
	}
	return "`" + f + "`"
}

func coerceWriteValue(meta modelMeta, field string, val any) any {
	if isNilValue(val) {
		return models.None
	}

	f, hasField := meta.lookupField(field)
	if hasField && f.References != nil {
		targetTable := meta.refTableFor(f)
		if !f.Required {
			if str, ok := asString(val); ok && str == "" {
				return models.None
			}
		}
		refVal := derefValue(val)
		if meta.refPKTypeFor(f) == schema.TypeInt64 {
			refVal = coerceInt64(refVal)
		}
		return toRecordID(targetTable, refVal)
	}

	if hasField {
		switch f.Type {
		case schema.TypeInt64:
			return coerceInt64(val)
		case schema.TypeFloat64:
			return coerceFloat64(val)
		case schema.TypeTime:
			return coerceDateTime(val)
		case schema.TypeBytes:
			return coerceBytes(val)
		}
	} else if isTimeFieldName(field) {
		return coerceDateTime(val)
	}

	return val
}

func coerceWhereScalar(meta modelMeta, field string, val any) any {
	if meta.isPK(field) {
		if isNilValue(val) {
			return models.None
		}
		pkVal := derefValue(val)
		if meta.pkType == schema.TypeInt64 {
			pkVal = coerceInt64(pkVal)
		}
		return toRecordID(meta.table, pkVal)
	}

	f, hasField := meta.lookupField(field)
	if hasField && f.References != nil {
		if isNilValue(val) {
			return models.None
		}
		if !f.Required {
			if str, ok := asString(val); ok && str == "" {
				return models.None
			}
		}
		refVal := derefValue(val)
		if meta.refPKTypeFor(f) == schema.TypeInt64 {
			refVal = coerceInt64(refVal)
		}
		return toRecordID(meta.refTableFor(f), refVal)
	}

	if isNilValue(val) {
		return models.None
	}

	if hasField {
		switch f.Type {
		case schema.TypeInt64:
			return coerceInt64(val)
		case schema.TypeFloat64:
			return coerceFloat64(val)
		case schema.TypeTime:
			return coerceDateTime(val)
		case schema.TypeBytes:
			return coerceBytes(val)
		}
	} else if isTimeFieldName(field) {
		return coerceDateTime(val)
	}

	return val
}

const (
	minExactInt64Float = -9223372036854775808.0 // -2^63
	maxExactInt64Bound = 9223372036854775808.0  // +2^63 (exclusive in IEEE-754 float64)
)

func coerceInt64(val any) any {
	if i, ok := coerceInt64Val(val); ok {
		return i
	}
	return val
}

func coerceInt64Val(val any) (int64, bool) {
	v := derefValue(val)
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	case int16:
		return int64(n), true
	case int8:
		return int64(n), true
	case uint:
		if uint64(n) <= math.MaxInt64 {
			return int64(n), true
		}
	case uint64:
		if n <= math.MaxInt64 {
			return int64(n), true
		}
	case uint32:
		return int64(n), true
	case uint16:
		return int64(n), true
	case uint8:
		return int64(n), true
	case float64:
		if !math.IsNaN(n) && !math.IsInf(n, 0) && math.Trunc(n) == n && n >= minExactInt64Float && n < maxExactInt64Bound {
			return int64(n), true
		}
	case float32:
		f64 := float64(n)
		if !math.IsNaN(f64) && !math.IsInf(f64, 0) && math.Trunc(f64) == f64 && f64 >= minExactInt64Float && f64 < maxExactInt64Bound {
			return int64(f64), true
		}
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		if f, err := n.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && math.Trunc(f) == f && f >= minExactInt64Float && f < maxExactInt64Bound {
			return int64(f), true
		}
	}
	return 0, false
}

func coerceFloat64(val any) any {
	if f, ok := coerceFloat64Val(val); ok {
		return f
	}
	return val
}

func coerceFloat64Val(val any) (float64, bool) {
	v := derefValue(val)
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	case int16:
		return float64(n), true
	case int8:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint64:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint16:
		return float64(n), true
	case uint8:
		return float64(n), true
	case json.Number:
		if f, err := n.Float64(); err == nil {
			return f, true
		}
	}
	return 0, false
}

func derefValue(val any) any {
	if val == nil {
		return nil
	}
	switch v := val.(type) {
	case *string:
		if v == nil {
			return nil
		}
		return *v
	case *int:
		if v == nil {
			return nil
		}
		return *v
	case *int64:
		if v == nil {
			return nil
		}
		return *v
	case *float64:
		if v == nil {
			return nil
		}
		return *v
	case *bool:
		if v == nil {
			return nil
		}
		return *v
	case *models.RecordID:
		if v == nil {
			return nil
		}
		return *v
	default:
		rv := reflect.ValueOf(val)
		if rv.Kind() == reflect.Pointer {
			if rv.IsNil() {
				return nil
			}
			return rv.Elem().Interface()
		}
		return val
	}
}

func isNilValue(val any) bool {
	if val == nil {
		return true
	}
	switch v := val.(type) {
	case models.CustomNil:
		return true
	case *models.CustomNil:
		return true
	case *time.Time:
		return v == nil
	case *string:
		return v == nil
	case *int:
		return v == nil
	case *int64:
		return v == nil
	case *float64:
		return v == nil
	case *bool:
		return v == nil
	case *models.RecordID:
		return v == nil
	case *models.CustomDateTime:
		return v == nil
	default:
		rv := reflect.ValueOf(val)
		return rv.Kind() == reflect.Pointer && rv.IsNil()
	}
}

func asString(val any) (string, bool) {
	switch v := val.(type) {
	case string:
		return v, true
	case *string:
		if v == nil {
			return "", false
		}
		return *v, true
	default:
		return "", false
	}
}

func isTimeFieldName(field string) bool {
	return strings.HasSuffix(field, "_at") || strings.HasSuffix(field, "_time") || field == "expires_at"
}

func coerceDateTime(val any) any {
	switch v := val.(type) {
	case models.CustomDateTime:
		return v
	case *models.CustomDateTime:
		if v == nil {
			return models.None
		}
		return *v
	case time.Time:
		return models.CustomDateTime{Time: v}
	case *time.Time:
		if v == nil {
			return models.None
		}
		return models.CustomDateTime{Time: *v}
	case string:
		return parseDateTimeString(v)
	case *string:
		if v == nil {
			return models.None
		}
		return parseDateTimeString(*v)
	default:
		return val
	}
}

func parseDateTimeString(s string) any {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return models.CustomDateTime{Time: t}
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return models.CustomDateTime{Time: t}
	}
	return s
}

var base64Encodings = []*base64.Encoding{
	base64.StdEncoding,
	base64.RawStdEncoding,
	base64.URLEncoding,
	base64.RawURLEncoding,
}

func coerceBytes(val any) any {
	switch v := val.(type) {
	case []byte:
		return v
	case string:
		if v == "" {
			return []byte{}
		}
		for _, enc := range base64Encodings {
			if decoded, err := enc.DecodeString(v); err == nil {
				return decoded
			}
		}
		return []byte(v)
	default:
		return val
	}
}

func toRecordID(table string, val any) any {
	if isNilValue(val) {
		return models.None
	}
	switch v := val.(type) {
	case models.RecordID:
		return v
	case *models.RecordID:
		return *v
	case string:
		return models.NewRecordID(table, stripTablePrefix(table, v))
	case *string:
		return models.NewRecordID(table, stripTablePrefix(table, *v))
	default:
		return models.NewRecordID(table, v)
	}
}

func stripTablePrefix(table, s string) string {
	prefix := table + ":"
	if strings.HasPrefix(s, prefix) {
		return strings.TrimPrefix(s, prefix)
	}
	return s
}

func (a *Adapter) normalizeRow(meta modelMeta, row map[string]any) map[string]any {
	out := make(map[string]any, len(row))
	_, hasRawID := row["id"]
	for k, v := range row {
		if k == "id" {
			out[meta.pkLogical] = normalizeTypedID(meta.table, meta.pkType, v)
			continue
		}
		if meta.pkLogical != "id" && (k == meta.pkLogical || k == meta.pkDB) {
			if !hasRawID {
				out[meta.pkLogical] = normalizeTypedID(meta.table, meta.pkType, v)
			}
			continue
		}
		logicalKey := k
		if mapped, ok := meta.dbToLogical[k]; ok {
			logicalKey = mapped
		}
		if f, ok := meta.lookupField(logicalKey); ok && f.References != nil {
			out[logicalKey] = a.normalizeReferenceValue(meta, f, v)
			continue
		}
		out[logicalKey] = normalizeValue(v)
	}
	return out
}

func (a *Adapter) normalizeReferenceValue(meta modelMeta, f schema.Field, v any) any {
	if isNilValue(v) {
		return nil
	}
	if nestedMap, isMap := asStringKeyMap(v); isMap {
		targetMeta := a.resolveModelMeta(f.References.Model)
		return a.normalizeRow(targetMeta, nestedMap)
	}
	switch slice := v.(type) {
	case []map[string]any:
		targetMeta := a.resolveModelMeta(f.References.Model)
		out := make([]any, len(slice))
		for i, elem := range slice {
			out[i] = a.normalizeRow(targetMeta, elem)
		}
		return out
	case []any:
		targetMeta := a.resolveModelMeta(f.References.Model)
		refTable := meta.refTableFor(f)
		refPKType := meta.refPKTypeFor(f)
		out := make([]any, len(slice))
		for i, elem := range slice {
			if elemMap, ok := asStringKeyMap(elem); ok {
				out[i] = a.normalizeRow(targetMeta, elemMap)
			} else {
				out[i] = normalizeTypedID(refTable, refPKType, elem)
			}
		}
		return out
	default:
		return normalizeTypedID(meta.refTableFor(f), meta.refPKTypeFor(f), v)
	}
}

func asStringKeyMap(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		if m == nil {
			return nil, false
		}
		return m, true
	case map[any]any:
		if m == nil {
			return nil, false
		}
		out := make(map[string]any, len(m))
		for k, val := range m {
			out[fmt.Sprint(k)] = val
		}
		return out, true
	default:
		return nil, false
	}
}

func normalizeTypedID(table string, idType schema.DataType, v any) any {
	if isNilValue(v) {
		return nil
	}

	raw := v
	switch id := v.(type) {
	case models.RecordID:
		raw = id.ID
	case *models.RecordID:
		raw = id.ID
	}

	if idType == schema.TypeInt64 {
		if i, ok := coerceInt64Val(raw); ok {
			return i
		}
		if s, ok := raw.(string); ok {
			if parsed, err := strconv.ParseInt(stripTablePrefix(table, s), 10, 64); err == nil {
				return parsed
			}
		}
	}

	switch s := raw.(type) {
	case string:
		return stripTablePrefix(table, s)
	case int64:
		return strconv.FormatInt(s, 10)
	case int:
		return strconv.Itoa(s)
	case uint64:
		return strconv.FormatUint(s, 10)
	default:
		return fmt.Sprint(raw)
	}
}

func normalizeValue(v any) any {
	if isNilValue(v) {
		return nil
	}
	switch val := v.(type) {
	case models.CustomDateTime:
		return val.Time
	case *models.CustomDateTime:
		return val.Time
	case models.RecordID:
		if s, ok := val.ID.(string); ok {
			return s
		}
		return fmt.Sprint(val.ID)
	case *models.RecordID:
		if s, ok := val.ID.(string); ok {
			return s
		}
		return fmt.Sprint(val.ID)
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			out[k] = normalizeValue(item)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			out[fmt.Sprint(k)] = normalizeValue(item)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = normalizeValue(item)
		}
		return out
	default:
		return v
	}
}

func toCountInt64(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case int32:
		return int64(n)
	case uint64:
		return int64(n)
	case uint32:
		return int64(n)
	case uint:
		return int64(n)
	case float64:
		return int64(n)
	case float32:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	case string:
		var i int64
		_, _ = fmt.Sscanf(n, "%d", &i)
		return i
	default:
		return 0
	}
}

func normalizeRawQueryResult(raw any) []map[string]any {
	if isNilValue(raw) {
		return []map[string]any{}
	}
	if m, ok := asStringKeyMap(raw); ok {
		return []map[string]any{normalizeRawMap(m)}
	}
	switch slice := raw.(type) {
	case []map[string]any:
		out := make([]map[string]any, len(slice))
		for i, row := range slice {
			out[i] = normalizeRawMap(row)
		}
		return out
	case []any:
		out := make([]map[string]any, 0, len(slice))
		for _, elem := range slice {
			if m, ok := asStringKeyMap(elem); ok {
				out = append(out, normalizeRawMap(m))
			} else {
				out = append(out, map[string]any{"result": normalizeValue(elem)})
			}
		}
		return out
	default:
		return []map[string]any{{"result": normalizeValue(raw)}}
	}
}

func normalizeRawMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = normalizeValue(v)
	}
	return out
}
