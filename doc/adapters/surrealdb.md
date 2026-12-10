# SurrealDB Database Adapter

`adapters/surrealdb` provides a SurrealDB 3.0+ implementation of `adapter.Adapter`, `adapter.SchemaExporter`, `adapter.Searcher`, and `adapter.RawExecutor` for [SurrealDB](https://surrealdb.com), built on the official `github.com/surrealdb/surrealdb.go` v1.7.0 CBOR client over WebSocket (`ws://`, `wss://`) and HTTP (`http://`, `https://`).

It operates over the compiled GoModularAuth schema (Core + Plugins), generating SurrealQL 3.0 `SCHEMAFULL` definitions with typed `record<table>` foreign-key links, `REFERENCE ON DELETE` referential integrity, direct O(1) `RecordID` lookups and mutations, symmetric CBOR type coercion, and context-propagated interactive transactions.

---

## 1. Features

- **SurrealDB 3.0 `SCHEMAFULL` DDL**: Generates deterministic `DEFINE TABLE ... SCHEMAFULL`, `DEFINE FIELD`, and `DEFINE INDEX` statements via `ExportSchema(ctx)` and `Migrate(ctx)` (with optional `SCHEMALESS` opt-out).
- **Native Record Links & Referential Integrity**: Maps `schema.Field.References` to `record<target_table>` / `option<record<target_table>>` with `REFERENCE ON DELETE CASCADE | UNSET | REJECT | IGNORE`.
- **Direct O(1) Record Access**: Single-primary-key lookups (`FindOne`) execute direct `surreal.Select` RPC calls by `models.RecordID`, while single-key `Update` and `Delete` target `UPDATE ONLY $target_id` and `DELETE ONLY $target_id` without table scans.
- **Lightweight Write Counts**: Multi-record `Update` statements project `RETURN id;` and multi-record `Delete` statements project `RETURN $before.id AS id;` rather than full documents (`RETURN BEFORE;`) to minimize wire overhead.
- **Custom Primary Keys & Column Mapping**: Resolves `Model.TableName`, non-`"id"` `Model.PrimaryKey` (such as `oauth_states.state`), and `Field.EffectiveDBName()` transparently across DDL, writes, `WHERE`/`ORDER BY`, and row normalization.
- **Context-Propagated Transactions**: Propagates `*surreal.Transaction` through `context.Context` as well as the transactional `*Adapter`, ensuring `bridge.New(ad).Transaction` and nested plugin calls execute atomically inside the active WebSocket transaction.
- **Native Extensions**: Exposes `Upsert`, `FindOneFetch`, and `FindManyFetch` directly on `*surrealdb.Adapter` for O(1) upserts and single-roundtrip `FETCH` graph resolution.
- **Full-Text Search (BM25) & Dialect DDL**: Implements `adapter.Searcher` using `DEFINE ANALYZER ... gma_ft` and `FULLTEXT ANALYZER gma_ft BM25` indexes declared via `schema.IndexFullText`, emits schema- and model-scoped `DialectDDL` statements (such as `DEFINE EVENT` or `DEFINE FUNCTION`), and implements `adapter.RawExecutor` (`Engine()` / `QueryRaw`) with full transaction participation.

---

## 2. Installation

```bash
go get github.com/BladiCreator/go-modular-auth/adapters/surrealdb
```

---

## 3. Configuration & Initialization

### Option A: From `Config`

```go
package main

import (
	"context"
	"log"
	"time"

	auth "github.com/BladiCreator/go-modular-auth"
	"github.com/BladiCreator/go-modular-auth/adapters/surrealdb"
)

func main() {
	ctx := context.Background()

	ad, err := surrealdb.NewFromConfig(ctx, surrealdb.Config{
		Endpoint:  "ws://localhost:8000/rpc",
		Namespace: "production",
		Database:  "authdb",
		Username:  "root",
		Password:  "rootpassword",
		AuthLevel: surrealdb.AuthLevelRoot, // default; or AuthLevelNamespace / AuthLevelDatabase
		Timeout:   10 * time.Second,
	})
	if err != nil {
		log.Fatalf("failed to connect to surrealdb: %v", err)
	}
	defer ad.Close(ctx)

	engine, err := auth.New(auth.Config{
		Adapter: ad,
	})
	if err != nil {
		log.Fatalf("failed to initialize auth: %v", err)
	}

	if err := ad.Migrate(ctx); err != nil {
		log.Fatalf("failed to migrate surrealdb schema: %v", err)
	}

	_ = engine
}
```

#### `Config` Reference

| Field | Type | Description |
| :--- | :--- | :--- |
| `Endpoint` | `string` | SurrealDB RPC endpoint (`ws://`, `wss://`, `http://`, `https://`). Use WebSocket for interactive transactions. |
| `Namespace` | `string` | Target SurrealDB namespace passed to `db.Use`. |
| `Database` | `string` | Target SurrealDB database passed to `db.Use`. |
| `Username` / `Password` | `string` | Credentials for `SignIn` when `Token` is empty. |
| `AuthLevel` | `AuthLevel` | Privilege level for `SignIn`: `AuthLevelRoot` (default, omits `NS`/`DB`), `AuthLevelNamespace` (sets `NS`), or `AuthLevelDatabase` (sets `NS` and `DB`). |
| `Access` | `string` | Optional SurrealDB v3 record access method (`AC`); sets `NS`, `DB`, and `AC` in `SignIn`. |
| `Token` | `string` | Optional pre-issued JWT passed to `db.Authenticate`. |
| `Timeout` | `time.Duration` | Connection and authentication timeout. |
| `Schemaless` | `bool` | Emits `DEFINE TABLE ... SCHEMALESS` instead of `SCHEMAFULL` when `true`. |
| `DisableReferences` | `bool` | Omits SurrealDB 3.0 `REFERENCE ON DELETE ...` clauses while retaining `record<table>` field types. |

### Option B: Wrapping an Existing `*surreal.DB` Client

```go
import (
	surreal "github.com/surrealdb/surrealdb.go"
	"github.com/BladiCreator/go-modular-auth/adapters/surrealdb"
)

// Default: SurrealDB 3.0 SCHEMAFULL + REFERENCE ON DELETE enabled
ad := surrealdb.New(db)

// Optional compatibility flags via functional options:
compatAd := surrealdb.New(
	db,
	surrealdb.WithSchemaless(true),
	surrealdb.WithDisableReferences(true),
)
```

---

## 4. Schema Export & SurrealQL 3.0 DDL Mapping

Once `auth.New` (or manual `ad.RegisterSchema(ctx, s)`) registers the compiled schema:

- `ad.ExportSchema(ctx)` returns all deterministic SurrealQL DDL statements without executing them.
- `ad.Migrate(ctx)` executes every exported DDL statement idempotently (`IF NOT EXISTS`).

### Type & Constraint Mapping

| GoModularAuth Schema Construct | Generated SurrealQL Definition |
| :--- | :--- |
| Model (`TableName` or `Name`) | `DEFINE TABLE IF NOT EXISTS <table> SCHEMAFULL;` (`SCHEMALESS` if opted out) |
| Primary key (`Model.PrimaryKey`) | Stored natively in SurrealDB record `id` (`<table>:<pk>`); omitted from `DEFINE FIELD` and mapped transparently to `Model.PrimaryKey` |
| `schema.TypeString` | `TYPE string` (optional: `TYPE option<string \| null>`) |
| `schema.TypeInt64` | `TYPE int` (optional: `TYPE option<int \| null>`) |
| `schema.TypeFloat64` | `TYPE float` (optional: `TYPE option<float \| null>`) |
| `schema.TypeBool` | `TYPE bool` (optional: `TYPE option<bool \| null>`) |
| `schema.TypeTime` | `TYPE datetime` (optional: `TYPE option<datetime \| null>`) |
| `schema.TypeBytes` | `TYPE bytes` (optional: `TYPE option<bytes \| null>`) |
| `schema.TypeJSON` | `TYPE any` |
| `Field.References` (`Required: true`) | `TYPE record<target_table> REFERENCE ON DELETE <ACTION>` |
| `Field.References` (`Required: false`) | `TYPE option<record<target_table>> REFERENCE ON DELETE <ACTION>` |
| `Reference.OnDelete` | `"CASCADE"` -> `ON DELETE CASCADE`, `"SET NULL"` -> `ON DELETE UNSET`, `"RESTRICT"` -> `ON DELETE REJECT`, default -> `ON DELETE IGNORE` |
| `Field.Unique == true` | `DEFINE INDEX IF NOT EXISTS idx_<table>_<col>_unique ON TABLE <table> FIELDS `<col>` UNIQUE;` |
| `Field.Indexed == true && !Unique` | `DEFINE INDEX IF NOT EXISTS idx_<table>_<col> ON TABLE <table> FIELDS `<col>`;` |
| `Model.Indexes` | `DEFINE INDEX IF NOT EXISTS <idx_name> ON TABLE <table> FIELDS <cols...> [UNIQUE];` |
| `schema.IndexFullText` | Emits `DEFINE ANALYZER IF NOT EXISTS gma_ft TOKENIZERS blank, class FILTERS lowercase, ascii;` once before tables, and `DEFINE INDEX IF NOT EXISTS <name> ON TABLE <table> FIELDS <col> FULLTEXT ANALYZER gma_ft BM25;` (per-column `<name>_<col>` for multi-field indexes) |
| `Schema.DialectDDL("surrealdb")` / `Model.DialectDDL("surrealdb")` | Emitted verbatim before tables (schema-level) and after each model's indexes (model-level, e.g. `DEFINE EVENT`) |

### Example Generated DDL

```surql
DEFINE TABLE IF NOT EXISTS users SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS `created_at` ON TABLE users TYPE datetime;
DEFINE FIELD IF NOT EXISTS `email` ON TABLE users TYPE string;
DEFINE INDEX IF NOT EXISTS idx_users_email_unique ON TABLE users FIELDS `email` UNIQUE;
DEFINE FIELD IF NOT EXISTS `email_verified` ON TABLE users TYPE option<bool | null> DEFAULT false;

DEFINE TABLE IF NOT EXISTS sessions SCHEMAFULL;
DEFINE FIELD IF NOT EXISTS `expires_at` ON TABLE sessions TYPE datetime;
DEFINE FIELD IF NOT EXISTS `revoked_at` ON TABLE sessions TYPE option<datetime | null>;
DEFINE FIELD IF NOT EXISTS `token_hash` ON TABLE sessions TYPE string;
DEFINE INDEX IF NOT EXISTS idx_sessions_token_hash_unique ON TABLE sessions FIELDS `token_hash` UNIQUE;
DEFINE FIELD IF NOT EXISTS `user_id` ON TABLE sessions TYPE record<users> REFERENCE ON DELETE CASCADE;
DEFINE INDEX IF NOT EXISTS idx_sessions_user_id ON TABLE sessions FIELDS `user_id`;
```

### CBOR Type Coercion

- **Record Links**: String IDs on primary keys and `Field.References` fields are converted to `models.RecordID` on `Create`, `Update`, `Upsert`, and `WHERE` predicates (including `OpIn`), and unwrapped back to plain string IDs on read. Optional empty/nil references encode as `models.None` (`NONE`).
- **Numeric Fields (`TypeInt64` & `TypeFloat64`)**: JSON-roundtripped `float64` / `json.Number` values for `TypeInt64` fields are coerced to `int64` (avoiding `SCHEMAFULL` `TYPE int` rejections), and integer / `json.Number` values for `TypeFloat64` fields are coerced to `float64` in both writes and `WHERE` predicates.
- **Timestamps**: `time.Time` and RFC3339 strings are converted to `models.CustomDateTime` in both writes and `WHERE` comparisons, and normalized back to `time.Time` on read.
- **Binary Fields (`TypeBytes`)**: Raw `[]byte` values and base64-encoded strings (such as payloads produced by JSON-marshaling repositories) are decoded into `[]byte` before CBOR serialization.
- **Query Operators**: `OpIn` flattens typed slices (`[]string`, `[]int64`, variadic `adapter.In`) and short-circuits empty slices to `false`. `OpLike` translates SQL `%` and `_` wildcards into SurrealDB 2.x/3.x `string::contains`, `string::starts_with`, `string::ends_with`, or multiline `(?s)` anchored `string::matches` regular expressions (with `NULL`/`NONE` guards on optional string fields).

---

## 5. Transactions

Interactive SurrealDB v3 transactions require a WebSocket endpoint (`ws://` or `wss://`). `Adapter.Transaction` attaches the active `*surreal.Transaction` to both `txAdapter` and `txCtx`, so direct adapter calls, `bridge.New(ad).Transaction`, and nested transactions all share the same atomic transaction:

```go
err := ad.Transaction(ctx, func(txCtx context.Context, tx adapter.Adapter) error {
	// Both tx and outer adapters/stores called with txCtx execute inside the same transaction.
	if _, err := tx.Create(txCtx, "users", map[string]any{
		"id":    "usr_1",
		"email": "alice@example.com",
	}); err != nil {
		return err // triggers tx.Cancel
	}
	return nil // triggers tx.Commit
})
```

---

## 6. Native SurrealDB Extensions

When holding the concrete `*surrealdb.Adapter`, callers can use SurrealDB-native operations in addition to the portable `adapter.Adapter` contract:

### O(1) `Upsert`

```go
row, err := ad.Upsert(ctx, "oauth_states", map[string]any{
	"state":       "st_abc123",
	"provider":    "github",
	"redirectURI": "https://app.example.com/callback",
})
```

### Single-Roundtrip `FETCH` (`FindOneFetch` & `FindManyFetch`)

`FindOneFetch` and `FindManyFetch` resolve `record<table>` links in-place via SurrealQL `FETCH` and recursively normalize the nested records using their target model schemas:

```go
sessionWithUser, err := ad.FindOneFetch(
	ctx,
	"sessions",
	[]adapter.Condition{adapter.Eq("id", "sess_1")},
	"user_id",
)
if err != nil {
	return err
}

userMap := sessionWithUser["user_id"].(map[string]any)
// userMap["id"], userMap["email"], etc. are already normalized!
```

### Full-Text Search (`adapter.Searcher`), `DialectDDL`, and `adapter.RawExecutor`

Models can declare portable `schema.IndexFullText` indexes alongside SurrealDB-specific `DialectDDL` (such as `DEFINE EVENT` triggers):

```go
articles := schema.NewModel("articles", "articles", "id")
_ = articles.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
_ = articles.AddField(schema.Field{Name: "title", Type: schema.TypeString, Required: true})
_ = articles.AddField(schema.Field{Name: "body", Type: schema.TypeString, Required: true})
articles.Indexes = append(articles.Indexes, schema.Index{
	Name:   "ft_articles",
	Fields: []string{"title", "body"},
	Kind:   schema.IndexFullText,
})
articles.AddDialectDDL(
	schema.DialectSurrealDB,
	`DEFINE EVENT IF NOT EXISTS article_audit ON TABLE articles WHEN $event = "CREATE" THEN (CREATE audit_logs SET article_id = <string>$after.id);`,
)
```

When all requested fields in `adapter.SearchQuery.Fields` are covered by `schema.IndexFullText`, `Adapter.Search` executes SurrealDB BM25 predicates ordered by combined `search::score(...) DESC` and strips the internal score alias from returned rows. Otherwise it falls back to null-safe case-insensitive `string::contains`:

```go
rows, err := ad.Search(ctx, adapter.SearchQuery{
	Model:  "articles",
	Query:  "modular auth",
	Fields: []string{"title", "body"},
	Where:  []adapter.Condition{adapter.Eq("published", true)},
	Limit:  20,
})
```

For engine-specific escape hatches, assert `adapter.RawExecutor` and check `Engine()` before executing parameterized SurrealQL (automatically joining active transactions):

```go
if raw, ok := ad.(adapter.RawExecutor); ok && raw.Engine() == schema.DialectSurrealDB {
	rows, err := raw.QueryRaw(ctx, "SELECT * FROM articles WHERE published = $pub;", map[string]any{
		"pub": true,
	})
	_ = rows
	_ = err
}
```
