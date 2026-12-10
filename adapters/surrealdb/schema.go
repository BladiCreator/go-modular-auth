package surrealdb

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BladiCreator/go-modular-auth/schema"
)

const (
	fullTextAnalyzerName = "gma_ft"
	fullTextAnalyzerDDL  = "DEFINE ANALYZER IF NOT EXISTS gma_ft TOKENIZERS blank, class FILTERS lowercase, ascii;"
	searchScoreAlias     = "__gma_score"
)

// RegisterSchema validates and registers the compiled schema into the adapter.
func (a *Adapter) RegisterSchema(ctx context.Context, s *schema.Schema) error {
	if s == nil {
		return fmt.Errorf("surrealdb: schema cannot be nil")
	}
	if err := s.Validate(); err != nil {
		return err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	a.schema = s.Clone()
	return nil
}

// ExportSchema returns all SurrealQL DDL statements (schema DialectDDL, full-text analyzer when needed,
// DEFINE TABLE, DEFINE FIELD, DEFINE INDEX, and model DialectDDL) for the registered schema,
// sorted deterministically.
func (a *Adapter) ExportSchema(ctx context.Context) ([]string, error) {
	a.mu.RLock()
	s := a.schema
	schemaless := a.schemaless
	disableRefs := a.disableReferences
	a.mu.RUnlock()

	if s == nil {
		return nil, fmt.Errorf("surrealdb: cannot export schema: no schema registered")
	}

	models := s.Models()
	names := make([]string, 0, len(models))
	for name := range models {
		names = append(names, name)
	}
	sort.Strings(names)

	stmts := make([]string, 0, len(names)*4)
	stmts = append(stmts, s.DialectDDL(schema.DialectSurrealDB)...)
	if hasFullTextIndex(models) {
		stmts = append(stmts, fullTextAnalyzerDDL)
	}
	for _, name := range names {
		stmts = append(stmts, buildModelDDL(s, models[name], schemaless, disableRefs)...)
	}
	return stmts, nil
}

func hasFullTextIndex(models map[string]*schema.Model) bool {
	for _, m := range models {
		for _, idx := range m.Indexes {
			if idx.Kind != schema.IndexFullText {
				continue
			}
			for _, fName := range idx.Fields {
				if !isModelPKField(m, fName) {
					return true
				}
			}
		}
	}
	return false
}

func isModelPKField(m *schema.Model, fieldName string) bool {
	if fieldName == m.PrimaryKey || fieldName == "id" {
		return true
	}
	if f, ok := m.GetField(fieldName); ok && f.EffectiveDBName() == "id" {
		return true
	}
	return false
}

// Migrate applies SurrealQL DDL definitions for tables, fields, and indexes based on the registered schema.
func (a *Adapter) Migrate(ctx context.Context) error {
	stmts, err := a.ExportSchema(ctx)
	if err != nil {
		return err
	}

	for _, stmt := range stmts {
		if _, err := query[any](ctx, a, stmt, nil); err != nil {
			return fmt.Errorf("surrealdb: migration failed on statement %q: %w", stmt, a.mapError(err))
		}
	}

	return nil
}

func buildModelDDL(s *schema.Schema, m *schema.Model, schemaless, disableRefs bool) []string {
	table := m.TableName
	if table == "" {
		table = m.Name
	}

	tableMode := "SCHEMAFULL"
	if schemaless {
		tableMode = "SCHEMALESS"
	}

	stmts := make([]string, 0, len(m.Fields)+len(m.Indexes)+1)
	stmts = append(stmts, fmt.Sprintf("DEFINE TABLE IF NOT EXISTS %s %s;", table, tableMode))

	explicitSingleCol := make(map[string]bool, len(m.Indexes))
	explicitSingleColUnique := make(map[string]bool, len(m.Indexes))
	explicitIdxNames := make(map[string]bool, len(m.Indexes))
	for _, idx := range m.Indexes {
		explicitIdxNames[idx.Name] = true
		if idx.Kind == schema.IndexFullText {
			continue
		}
		if len(idx.Fields) == 1 {
			col := idx.Fields[0]
			if col == m.PrimaryKey {
				col = "id"
			} else if f, ok := m.GetField(col); ok {
				col = f.EffectiveDBName()
			}
			if col == "id" {
				continue
			}
			explicitSingleCol[col] = true
			if idx.Unique {
				explicitSingleColUnique[col] = true
			}
		}
	}

	fieldNames := make([]string, 0, len(m.Fields))
	for fName := range m.Fields {
		fieldNames = append(fieldNames, fName)
	}
	sort.Strings(fieldNames)

	for _, fName := range fieldNames {
		f := m.Fields[fName]
		dbName := f.EffectiveDBName()
		if f.Name == m.PrimaryKey || dbName == "id" {
			continue
		}

		var surrealType string
		var refClause string
		if f.References != nil {
			targetTable := resolveSchemaTable(s, f.References.Model)
			if f.Required {
				surrealType = "record<" + targetTable + ">"
			} else {
				surrealType = "option<record<" + targetTable + ">>"
			}
			if !disableRefs {
				refClause = formatReferenceClause(f.References.OnDelete)
			}
		} else {
			surrealType = mapSurrealType(f.Type)
			if !f.Required && surrealType != "any" {
				surrealType = "option<" + surrealType + " | null>"
			}
		}

		defaultClause := ""
		if f.Default != nil {
			defaultClause = " DEFAULT " + formatSurrealDefault(f.Type, f.Default)
		}

		stmts = append(stmts, fmt.Sprintf(
			"DEFINE FIELD IF NOT EXISTS %s ON TABLE %s TYPE %s%s%s;",
			quoteField(dbName),
			table,
			surrealType,
			defaultClause,
			refClause,
		))

		if f.Unique {
			idxName := fmt.Sprintf("idx_%s_%s_unique", table, dbName)
			if !explicitSingleColUnique[dbName] && !explicitIdxNames[idxName] {
				stmts = append(stmts, fmt.Sprintf("DEFINE INDEX IF NOT EXISTS %s ON TABLE %s FIELDS %s UNIQUE;", idxName, table, quoteField(dbName)))
			}
		} else if f.Indexed {
			idxName := fmt.Sprintf("idx_%s_%s", table, dbName)
			if !explicitSingleCol[dbName] && !explicitIdxNames[idxName] {
				stmts = append(stmts, fmt.Sprintf("DEFINE INDEX IF NOT EXISTS %s ON TABLE %s FIELDS %s;", idxName, table, quoteField(dbName)))
			}
		}
	}

	indexes := make([]schema.Index, len(m.Indexes))
	copy(indexes, m.Indexes)
	sort.Slice(indexes, func(i, j int) bool {
		return indexes[i].Name < indexes[j].Name
	})

	for _, idx := range indexes {
		if len(idx.Fields) == 0 {
			continue
		}
		fields := make([]string, len(idx.Fields))
		rawCols := make([]string, len(idx.Fields))
		for i, fieldName := range idx.Fields {
			col := fieldName
			if fieldName == m.PrimaryKey {
				col = "id"
			} else if f, ok := m.GetField(fieldName); ok {
				col = f.EffectiveDBName()
			}
			rawCols[i] = col
			fields[i] = quoteField(col)
		}
		if len(rawCols) == 1 && rawCols[0] == "id" {
			continue
		}

		if idx.Kind == schema.IndexFullText {
			nonPKCols := make([]string, 0, len(rawCols))
			nonPKFields := make([]string, 0, len(fields))
			for i, col := range rawCols {
				if col == "id" {
					continue
				}
				nonPKCols = append(nonPKCols, col)
				nonPKFields = append(nonPKFields, fields[i])
			}
			if len(nonPKCols) == 0 {
				continue
			}
			if len(nonPKCols) == 1 && len(rawCols) == 1 {
				stmts = append(stmts, fmt.Sprintf(
					"DEFINE INDEX IF NOT EXISTS %s ON TABLE %s FIELDS %s FULLTEXT ANALYZER %s BM25;",
					idx.Name, table, nonPKFields[0], fullTextAnalyzerName,
				))
				continue
			}
			for i, col := range nonPKCols {
				stmts = append(stmts, fmt.Sprintf(
					"DEFINE INDEX IF NOT EXISTS %s_%s ON TABLE %s FIELDS %s FULLTEXT ANALYZER %s BM25;",
					idx.Name, col, table, nonPKFields[i], fullTextAnalyzerName,
				))
			}
			continue
		}

		uniqueClause := ""
		if idx.Unique {
			uniqueClause = " UNIQUE"
		}
		stmts = append(stmts, fmt.Sprintf("DEFINE INDEX IF NOT EXISTS %s ON TABLE %s FIELDS %s%s;", idx.Name, table, strings.Join(fields, ", "), uniqueClause))
	}

	stmts = append(stmts, m.DialectDDL(schema.DialectSurrealDB)...)

	return stmts
}

func resolveSchemaTable(s *schema.Schema, modelName string) string {
	if s == nil {
		return modelName
	}
	target, ok := s.GetModel(modelName)
	if !ok || target == nil {
		return modelName
	}
	if target.TableName != "" {
		return target.TableName
	}
	if target.Name != "" {
		return target.Name
	}
	return modelName
}

func formatReferenceClause(onDelete string) string {
	switch strings.ToUpper(strings.TrimSpace(onDelete)) {
	case "CASCADE":
		return " REFERENCE ON DELETE CASCADE"
	case "SET NULL", "UNSET":
		return " REFERENCE ON DELETE UNSET"
	case "RESTRICT", "REJECT":
		return " REFERENCE ON DELETE REJECT"
	default:
		return " REFERENCE ON DELETE IGNORE"
	}
}

func formatSurrealDefault(dt schema.DataType, val any) string {
	if dt == schema.TypeFloat64 {
		if f, ok := coerceFloat64Val(val); ok {
			return formatFloatLiteral(strconv.FormatFloat(f, 'g', -1, 64))
		}
	}
	switch v := val.(type) {
	case string:
		return strconv.Quote(v)
	case bool:
		return strconv.FormatBool(v)
	case int:
		return strconv.Itoa(v)
	case int8:
		return strconv.FormatInt(int64(v), 10)
	case int16:
		return strconv.FormatInt(int64(v), 10)
	case int32:
		return strconv.FormatInt(int64(v), 10)
	case int64:
		return strconv.FormatInt(v, 10)
	case uint:
		return strconv.FormatUint(uint64(v), 10)
	case uint8:
		return strconv.FormatUint(uint64(v), 10)
	case uint16:
		return strconv.FormatUint(uint64(v), 10)
	case uint32:
		return strconv.FormatUint(uint64(v), 10)
	case uint64:
		return strconv.FormatUint(v, 10)
	case float32:
		return formatFloatLiteral(strconv.FormatFloat(float64(v), 'g', -1, 32))
	case float64:
		return formatFloatLiteral(strconv.FormatFloat(v, 'g', -1, 64))
	case time.Time:
		return "d" + strconv.Quote(v.UTC().Format(time.RFC3339Nano))
	default:
		if b, err := json.Marshal(v); err == nil {
			return string(b)
		}
		return fmt.Sprintf("%v", v)
	}
}

func formatFloatLiteral(s string) string {
	if !strings.ContainsAny(s, ".eE") {
		return s + ".0"
	}
	return s
}

type modelMeta struct {
	name         string
	table        string
	pkLogical    string
	pkDB         string
	pkType       schema.DataType
	fields       map[string]schema.Field
	dbToLogical  map[string]string
	refTables    map[string]string
	refPKTypes   map[string]schema.DataType
	fullTextCols map[string]bool
}

func (a *Adapter) resolveModelMeta(model string) modelMeta {
	meta := modelMeta{
		name:      model,
		table:     model,
		pkLogical: "id",
		pkDB:      "id",
		pkType:    schema.TypeString,
	}

	a.mu.RLock()
	s := a.schema
	a.mu.RUnlock()

	if s == nil {
		return meta
	}

	m, ok := s.GetModel(model)
	if !ok || m == nil {
		return meta
	}

	if m.TableName != "" {
		meta.table = m.TableName
	} else if m.Name != "" {
		meta.table = m.Name
	}
	if m.PrimaryKey != "" {
		meta.pkLogical = m.PrimaryKey
		meta.pkDB = m.PrimaryKey
	}
	if pkField, hasPK := m.Fields[meta.pkLogical]; hasPK {
		meta.pkDB = pkField.EffectiveDBName()
		meta.pkType = pkField.Type
	}

	meta.fields = m.Fields
	meta.dbToLogical = make(map[string]string, len(m.Fields))
	meta.refTables = make(map[string]string)
	meta.refPKTypes = make(map[string]schema.DataType)
	meta.fullTextCols = make(map[string]bool)
	for logicalName, f := range m.Fields {
		if logicalName != meta.pkLogical {
			meta.dbToLogical[f.EffectiveDBName()] = logicalName
		}
		if f.References != nil {
			meta.refTables[logicalName] = resolveSchemaTable(s, f.References.Model)
			if targetModel, ok := s.GetModel(f.References.Model); ok && targetModel != nil {
				if tf, ok := targetModel.GetField(f.References.Field); ok {
					meta.refPKTypes[logicalName] = tf.Type
				}
			}
		}
	}
	for _, idx := range m.Indexes {
		if idx.Kind != schema.IndexFullText {
			continue
		}
		for _, fName := range idx.Fields {
			if meta.isPK(fName) {
				continue
			}
			col := meta.resolveDBColumn(fName)
			if col == "id" {
				continue
			}
			meta.fullTextCols[col] = true
		}
	}

	return meta
}

func (m modelMeta) hasFullText(dbCol string) bool {
	return m.fullTextCols[dbCol]
}

func (m modelMeta) refPKTypeFor(f schema.Field) schema.DataType {
	if f.References == nil {
		return schema.TypeString
	}
	if m.refPKTypes != nil {
		if dt, ok := m.refPKTypes[f.Name]; ok && dt != "" {
			return dt
		}
	}
	return schema.TypeString
}

func (m modelMeta) refTableFor(f schema.Field) string {
	if f.References == nil {
		return ""
	}
	if m.refTables != nil {
		if t, ok := m.refTables[f.Name]; ok && t != "" {
			return t
		}
	}
	return f.References.Model
}

func (m modelMeta) isPK(field string) bool {
	return field == "id" || field == m.pkLogical || field == m.pkDB
}

func (m modelMeta) resolveDBColumn(field string) string {
	if m.isPK(field) {
		return "id"
	}
	if m.fields != nil {
		if f, ok := m.fields[field]; ok {
			return f.EffectiveDBName()
		}
		if _, ok := m.dbToLogical[field]; ok {
			return field
		}
	}
	return field
}

func (m modelMeta) lookupField(field string) (schema.Field, bool) {
	if m.fields == nil {
		return schema.Field{}, false
	}
	if f, ok := m.fields[field]; ok {
		return f, true
	}
	if logical, ok := m.dbToLogical[field]; ok {
		f, ok := m.fields[logical]
		return f, ok
	}
	return schema.Field{}, false
}

func (m modelMeta) extractPK(data map[string]any) (any, bool) {
	if v, ok := data[m.pkLogical]; ok {
		return v, true
	}
	if m.pkDB != m.pkLogical {
		if v, ok := data[m.pkDB]; ok {
			return v, true
		}
	}
	if m.pkLogical != "id" && m.pkDB != "id" {
		if v, ok := data["id"]; ok {
			return v, true
		}
	}
	return nil, false
}

func mapSurrealType(dt schema.DataType) string {
	switch dt {
	case schema.TypeString:
		return "string"
	case schema.TypeInt64:
		return "int"
	case schema.TypeFloat64:
		return "float"
	case schema.TypeBool:
		return "bool"
	case schema.TypeTime:
		return "datetime"
	case schema.TypeBytes:
		return "bytes"
	case schema.TypeJSON:
		return "any"
	default:
		return "any"
	}
}
