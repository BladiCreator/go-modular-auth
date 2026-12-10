package sqladapter

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BladiCreator/go-modular-auth/adapter"
	"github.com/BladiCreator/go-modular-auth/schema"
)

func sampleSchema() *schema.Schema {
	s := schema.New()
	_ = s.AddModel(&schema.Model{
		Name:       "users",
		TableName:  "auth_users",
		PrimaryKey: "id",
		Fields: map[string]schema.Field{
			"id": {
				Name:     "id",
				Type:     schema.TypeString,
				Required: true,
			},
			"email": {
				Name:     "email",
				Type:     schema.TypeString,
				Required: true,
				Unique:   true,
			},
			"created_at": {
				Name:     "created_at",
				DBName:   "created_time",
				Type:     schema.TypeTime,
				Required: true,
			},
		},
		Indexes: []schema.Index{
			{
				Name:   "idx_users_email",
				Fields: []string{"email"},
				Unique: true,
			},
		},
	})
	_ = s.AddModel(&schema.Model{
		Name:       "accounts",
		TableName:  "auth_accounts",
		PrimaryKey: "id",
		Fields: map[string]schema.Field{
			"id": {
				Name:     "id",
				Type:     schema.TypeString,
				Required: true,
			},
			"user_id": {
				Name:     "user_id",
				Type:     schema.TypeString,
				Required: true,
				References: &schema.Reference{
					Model:    "users",
					Field:    "id",
					OnDelete: "CASCADE",
				},
			},
		},
	})
	return s
}

func TestBaseAdapter_RegisterSchema(t *testing.T) {
	ad := New(nil, Postgres)

	if err := ad.RegisterSchema(context.Background(), nil); err == nil {
		t.Fatal("expected error registering nil schema")
	}

	invalidSchema := schema.New()
	_ = invalidSchema.AddModel(&schema.Model{
		Name:       "bad",
		TableName:  "bad",
		PrimaryKey: "id",
		Fields: map[string]schema.Field{
			"bad_field": {
				Name: "bad_field",
				Type: "unsupported_type",
			},
		},
	})
	if err := ad.RegisterSchema(context.Background(), invalidSchema); err == nil {
		t.Fatal("expected validation error for invalid schema")
	}

	validSchema := sampleSchema()
	if err := ad.RegisterSchema(context.Background(), validSchema); err != nil {
		t.Fatalf("unexpected error registering valid schema: %v", err)
	}

	// Verify cloned
	m, err := ad.getModel("users")
	if err != nil {
		t.Fatalf("expected model users to be found: %v", err)
	}
	if m.TableName != "auth_users" {
		t.Errorf("expected table name auth_users, got %s", m.TableName)
	}

	// Dynamic fallback for unregistered models
	fallback, err := ad.getModel("unknown_table")
	if err != nil {
		t.Fatalf("unexpected error on fallback model: %v", err)
	}
	if fallback.TableName != "unknown_table" {
		t.Errorf("expected fallback table name unknown_table, got %s", fallback.TableName)
	}
}

func TestBaseAdapter_DDLGeneration_Postgres(t *testing.T) {
	ad := New(nil, Postgres)
	s := sampleSchema()
	_ = ad.RegisterSchema(context.Background(), s)

	userModel, _ := s.GetModel("users")
	ddl := ad.buildCreateTableDDL(userModel)
	if !strings.HasPrefix(ddl, `CREATE TABLE IF NOT EXISTS "auth_users"`) {
		t.Errorf("unexpected postgres table DDL: %s", ddl)
	}
	if !strings.Contains(ddl, `"id" VARCHAR(255) PRIMARY KEY`) {
		t.Errorf("missing primary key in DDL: %s", ddl)
	}
	if !strings.Contains(ddl, `"email" VARCHAR(255) NOT NULL UNIQUE`) {
		t.Errorf("missing unique field in DDL: %s", ddl)
	}
	if !strings.Contains(ddl, `"created_time" TIMESTAMPTZ NOT NULL`) {
		t.Errorf("missing DBName or type in DDL: %s", ddl)
	}

	accountModel, _ := s.GetModel("accounts")
	accountDDL := ad.buildCreateTableDDL(accountModel)
	if !strings.Contains(accountDDL, `REFERENCES "auth_users"("id") ON DELETE CASCADE`) {
		t.Errorf("missing foreign key in DDL: %s", accountDDL)
	}

	idxDDL := ad.buildCreateIndexDDL(userModel, userModel.Indexes[0])
	if idxDDL != `CREATE UNIQUE INDEX IF NOT EXISTS "idx_users_email" ON "auth_users" ("email")` {
		t.Errorf("unexpected index DDL: %s", idxDDL)
	}
}

func TestBaseAdapter_DDLGeneration_SQLite(t *testing.T) {
	ad := New(nil, SQLite)
	s := sampleSchema()
	_ = ad.RegisterSchema(context.Background(), s)

	userModel, _ := s.GetModel("users")
	ddl := ad.buildCreateTableDDL(userModel)
	if !strings.HasPrefix(ddl, `CREATE TABLE IF NOT EXISTS "auth_users"`) {
		t.Errorf("unexpected sqlite table DDL: %s", ddl)
	}
	if !strings.Contains(ddl, `"created_time" DATETIME NOT NULL`) {
		t.Errorf("missing DATETIME type in DDL: %s", ddl)
	}

	accountModel, _ := s.GetModel("accounts")
	accountDDL := ad.buildCreateTableDDL(accountModel)
	if strings.Contains(accountDDL, `REFERENCES`) {
		t.Errorf("sqlite should not contain REFERENCES in this DDL: %s", accountDDL)
	}
}

func TestBaseAdapter_DDLGeneration_MySQL(t *testing.T) {
	ad := New(nil, MySQL)
	s := sampleSchema()
	_ = ad.RegisterSchema(context.Background(), s)

	userModel, _ := s.GetModel("users")
	ddl := ad.buildCreateTableDDL(userModel)
	if !strings.HasPrefix(ddl, "CREATE TABLE IF NOT EXISTS `auth_users`") {
		t.Errorf("unexpected mysql table DDL: %s", ddl)
	}
	if !strings.Contains(ddl, "`created_time` DATETIME(6) NOT NULL") {
		t.Errorf("missing DATETIME(6) type in DDL: %s", ddl)
	}

	idxDDL := ad.buildCreateIndexDDL(userModel, userModel.Indexes[0])
	if idxDDL != "CREATE UNIQUE INDEX IF NOT EXISTS `idx_users_email` ON `auth_users` (`email`)" {
		t.Errorf("unexpected mysql index DDL: %s", idxDDL)
	}
}

func TestBaseAdapter_ConditionBuilder(t *testing.T) {
	ad := New(nil, Postgres)
	s := sampleSchema()
	userModel, _ := s.GetModel("users")

	// 1. OpEq
	clause, args := ad.buildCondition(userModel, adapter.Eq("email", "alice@example.com"), 1)
	if clause != `"email" = $1` || len(args) != 1 || args[0] != "alice@example.com" {
		t.Errorf("unexpected Eq condition: clause=%s args=%v", clause, args)
	}

	// 2. OpEq with DBName mapping
	clause, args = ad.buildCondition(userModel, adapter.Eq("created_at", time.Time{}), 1)
	if clause != `"created_time" = $1` {
		t.Errorf("expected DBName created_time, got %s", clause)
	}

	// 3. OpIsNull / OpIsNotNull
	clause, args = ad.buildCondition(userModel, adapter.IsNull("email"), 1)
	if clause != `"email" IS NULL` || len(args) != 0 {
		t.Errorf("unexpected IsNull: %s", clause)
	}
	clause, args = ad.buildCondition(userModel, adapter.IsNotNull("email"), 1)
	if clause != `"email" IS NOT NULL` || len(args) != 0 {
		t.Errorf("unexpected IsNotNull: %s", clause)
	}

	// 4. OpIn with variadic args
	clause, args = ad.buildCondition(userModel, adapter.In("id", "u1", "u2"), 2)
	if clause != `"id" IN ($2, $3)` || len(args) != 2 {
		t.Errorf("unexpected In: clause=%s args=%v", clause, args)
	}

	// OpIn with slice
	clause, args = ad.buildCondition(userModel, adapter.In("id", []string{"u1", "u2"}), 2)
	if clause != `"id" IN ($2, $3)` || len(args) != 2 {
		t.Errorf("unexpected In with slice: clause=%s args=%v", clause, args)
	}

	// Empty In
	clause, args = ad.buildCondition(userModel, adapter.In("id"), 1)
	if clause != "1 = 0" || len(args) != 0 {
		t.Errorf("unexpected empty In: clause=%s args=%v", clause, args)
	}
}

func TestDialects_ErrorMapping(t *testing.T) {
	// ErrNoRows
	if !errors.Is(Postgres.MapError(sql.ErrNoRows), adapter.ErrNotFound) {
		t.Errorf("expected ErrNotFound for postgres ErrNoRows")
	}
	if !errors.Is(SQLite.MapError(sql.ErrNoRows), adapter.ErrNotFound) {
		t.Errorf("expected ErrNotFound for sqlite ErrNoRows")
	}
	if !errors.Is(MySQL.MapError(sql.ErrNoRows), adapter.ErrNotFound) {
		t.Errorf("expected ErrNotFound for mysql ErrNoRows")
	}

	// Conflicts
	pgErr := errors.New("ERROR: duplicate key value violates unique constraint 23505")
	if !errors.Is(Postgres.MapError(pgErr), adapter.ErrConflict) {
		t.Errorf("expected ErrConflict for postgres 23505: %v", Postgres.MapError(pgErr))
	}

	sqliteErr := errors.New("UNIQUE constraint failed: auth_users.email")
	if !errors.Is(SQLite.MapError(sqliteErr), adapter.ErrConflict) {
		t.Errorf("expected ErrConflict for sqlite constraint: %v", SQLite.MapError(sqliteErr))
	}

	mysqlErr := errors.New("Error 1062 (23000): Duplicate entry 'test' for key 'email'")
	if !errors.Is(MySQL.MapError(mysqlErr), adapter.ErrConflict) {
		t.Errorf("expected ErrConflict for mysql 1062: %v", MySQL.MapError(mysqlErr))
	}

	// Nil error
	if Postgres.MapError(nil) != nil {
		t.Errorf("expected nil error on nil input")
	}

	// Unrelated error
	otherErr := errors.New("connection reset by peer")
	if Postgres.MapError(otherErr) != otherErr {
		t.Errorf("expected unchanged error for unrelated error")
	}
}

// --- In-Memory Driver Mock for database/sql ---

type recordedSQL struct {
	query string
	args  []driver.Value
	inTx  bool
}

type mockDriver struct {
	mu          sync.Mutex
	queries     []string
	recorded    []recordedSQL
	rows        map[string][]map[string]any
	emptyResult bool
}

func (d *mockDriver) Open(name string) (driver.Conn, error) {
	return &mockConn{d: d}, nil
}

func (d *mockDriver) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.queries = nil
	d.recorded = nil
	d.emptyResult = false
}

func (d *mockDriver) lastRecorded() (recordedSQL, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.recorded) == 0 {
		return recordedSQL{}, false
	}
	return d.recorded[len(d.recorded)-1], true
}

type mockConn struct {
	d    *mockDriver
	inTx bool
}

func (c *mockConn) Prepare(query string) (driver.Stmt, error) {
	return &mockStmt{c: c, query: query}, nil
}

func (c *mockConn) Close() error { return nil }

func (c *mockConn) Begin() (driver.Tx, error) {
	c.inTx = true
	return &mockTx{c: c}, nil
}

type mockTx struct {
	c *mockConn
}

func (t *mockTx) Commit() error {
	t.c.inTx = false
	return nil
}

func (t *mockTx) Rollback() error {
	t.c.inTx = false
	return nil
}

type mockStmt struct {
	c     *mockConn
	query string
}

func (s *mockStmt) Close() error { return nil }

func (s *mockStmt) NumInput() int { return -1 }

func (s *mockStmt) Exec(args []driver.Value) (driver.Result, error) {
	s.c.d.mu.Lock()
	defer s.c.d.mu.Unlock()
	argsCopy := append([]driver.Value(nil), args...)
	s.c.d.queries = append(s.c.d.queries, s.query)
	s.c.d.recorded = append(s.c.d.recorded, recordedSQL{query: s.query, args: argsCopy, inTx: s.c.inTx})
	return driver.RowsAffected(1), nil
}

func (s *mockStmt) Query(args []driver.Value) (driver.Rows, error) {
	s.c.d.mu.Lock()
	defer s.c.d.mu.Unlock()
	argsCopy := append([]driver.Value(nil), args...)
	s.c.d.queries = append(s.c.d.queries, s.query)
	s.c.d.recorded = append(s.c.d.recorded, recordedSQL{query: s.query, args: argsCopy, inTx: s.c.inTx})

	if s.c.d.emptyResult {
		return &mockRows{
			columns: []string{"id", "email"},
			data:    nil,
		}, nil
	}

	if strings.Contains(s.query, "COUNT(*)") {
		return &mockRows{
			columns: []string{"count"},
			data:    [][]driver.Value{{int64(42)}},
		}, nil
	}

	return &mockRows{
		columns: []string{"id", "email"},
		data: [][]driver.Value{
			{"u-1", "user1@example.com"},
		},
	}, nil
}

type mockRows struct {
	columns []string
	data    [][]driver.Value
	idx     int
}

func (r *mockRows) Columns() []string { return r.columns }

func (r *mockRows) Close() error { return nil }

func (r *mockRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	for i, v := range r.data[r.idx] {
		dest[i] = v
	}
	r.idx++
	return nil
}

var (
	mockDriverOnce sync.Once
	testDriver     = &mockDriver{
		rows: make(map[string][]map[string]any),
	}
)

func initMockDB(t *testing.T) *sql.DB {
	mockDriverOnce.Do(func() {
		sql.Register("mock_sql_driver", testDriver)
	})
	db, err := sql.Open("mock_sql_driver", "mock_dsn")
	if err != nil {
		t.Fatalf("failed to open mock db: %v", err)
	}
	return db
}

func TestBaseAdapter_CRUDAndTransactionWithMockDB(t *testing.T) {
	db := initMockDB(t)
	defer db.Close()

	ba := New(db, Postgres)
	if ba.DB() != db {
		t.Fatal("expected DB() to match injected db")
	}
	if ba.Dialect() != Postgres {
		t.Fatal("expected Dialect() to match Postgres")
	}

	ctx := context.Background()

	// 1. Migrate with schema
	s := sampleSchema()
	if err := ba.RegisterSchema(ctx, s); err != nil {
		t.Fatalf("RegisterSchema failed: %v", err)
	}
	if err := ba.Migrate(ctx); err != nil {
		t.Fatalf("Migrate failed: %v", err)
	}

	// 2. Create
	createData := map[string]any{
		"id":         "user-123",
		"email":      "test@example.com",
		"created_at": time.Now(),
	}
	created, err := ba.Create(ctx, "users", createData)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if created["id"] != "user-123" {
		t.Fatalf("expected id user-123, got %v", created["id"])
	}

	// 3. FindOne & FindMany
	one, err := ba.FindOne(ctx, "users", []adapter.Condition{adapter.Eq("id", "u-1")})
	if err != nil {
		t.Fatalf("FindOne failed: %v", err)
	}
	if one["id"] != "u-1" {
		t.Errorf("expected id u-1, got %v", one["id"])
	}

	many, err := ba.FindMany(ctx, adapter.Query{
		Model:  "users",
		Where:  []adapter.Condition{adapter.Eq("email", "user1@example.com")},
		SortBy: "email",
		Desc:   true,
		Limit:  10,
		Offset: 0,
	})
	if err != nil {
		t.Fatalf("FindMany failed: %v", err)
	}
	if len(many) != 1 {
		t.Fatalf("expected 1 record from FindMany, got %d", len(many))
	}

	// 4. Update
	affected, err := ba.Update(ctx, "users", []adapter.Condition{adapter.Eq("id", "u-1")}, map[string]any{
		"email": "updated@example.com",
	})
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if affected != 1 {
		t.Errorf("expected 1 row affected, got %d", affected)
	}

	// Empty update returns 0
	affEmpty, err := ba.Update(ctx, "users", nil, map[string]any{})
	if err != nil || affEmpty != 0 {
		t.Errorf("expected 0 affected on empty update")
	}

	// 5. Delete
	deleted, err := ba.Delete(ctx, "users", []adapter.Condition{adapter.Eq("id", "u-1")})
	if err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if deleted != 1 {
		t.Errorf("expected 1 deleted, got %d", deleted)
	}

	// 6. Count
	count, err := ba.Count(ctx, "users", []adapter.Condition{adapter.Eq("email", "test@example.com")})
	if err != nil {
		t.Fatalf("Count failed: %v", err)
	}
	if count != 42 {
		t.Errorf("expected count 42, got %d", count)
	}

	// 7. Transaction
	err = ba.Transaction(ctx, func(txCtx context.Context, tx adapter.Adapter) error {
		_, txErr := tx.Create(txCtx, "users", createData)
		return txErr
	})
	if err != nil {
		t.Fatalf("Transaction failed: %v", err)
	}
}

func TestRewriteNamedParams(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		dialect  Dialect
		query    string
		vars     map[string]any
		wantSQL  string
		wantArgs []any
		wantErr  bool
	}{
		{
			name:     "postgres rewrites repeated named params sequentially",
			dialect:  Postgres,
			query:    "SELECT * FROM users WHERE email = @email OR backup = @email AND org = @org_id",
			vars:     map[string]any{"email": "a@b.com", "org_id": "org_1"},
			wantSQL:  "SELECT * FROM users WHERE email = $1 OR backup = $2 AND org = $3",
			wantArgs: []any{"a@b.com", "a@b.com", "org_1"},
		},
		{
			name:     "mysql uses question mark placeholders",
			dialect:  MySQL,
			query:    "SELECT * FROM users WHERE id = @id AND status = @status",
			vars:     map[string]any{"id": "u1", "status": "active"},
			wantSQL:  "SELECT * FROM users WHERE id = ? AND status = ?",
			wantArgs: []any{"u1", "active"},
		},
		{
			name:     "ignores @ inside single quotes, escaped quotes, double quotes, dollar quotes, and comments",
			dialect:  Postgres,
			query:    "SELECT 'alice@example.com', 'it''s @ignored', \"col@name\", $$body @skip$$, $tag$tagged @skip$tag$ -- line @comment\n/* block @comment */ FROM users WHERE vec @@ plainto_tsquery('simple', @term) AND note = @note",
			vars:     map[string]any{"term": "auth", "note": "ok"},
			wantSQL:  "SELECT 'alice@example.com', 'it''s @ignored', \"col@name\", $$body @skip$$, $tag$tagged @skip$tag$ -- line @comment\n/* block @comment */ FROM users WHERE vec @@ plainto_tsquery('simple', $1) AND note = $2",
			wantArgs: []any{"auth", "ok"},
		},
		{
			name:     "ignores @ preceded by alphanumeric or @",
			dialect:  Postgres,
			query:    "SELECT foo@bar, @@baz, @valid FROM t",
			vars:     map[string]any{"valid": 42},
			wantSQL:  "SELECT foo@bar, @@baz, $1 FROM t",
			wantArgs: []any{42},
		},
		{
			name:    "missing named param returns error",
			dialect: Postgres,
			query:   "SELECT * FROM users WHERE id = @missing",
			vars:    map[string]any{"other": "1"},
			wantErr: true,
		},
		{
			name:     "query with no params succeeds with nil vars",
			dialect:  SQLite,
			query:    "SELECT 1",
			vars:     nil,
			wantSQL:  "SELECT 1",
			wantArgs: []any{},
		},
		{
			name:     "mysql handles backslash-escaped quotes inside string literals",
			dialect:  MySQL,
			query:    `SELECT 'don\'t rewrite @ignored \\' , @real`,
			vars:     map[string]any{"real": "ok"},
			wantSQL:  `SELECT 'don\'t rewrite @ignored \\' , ?`,
			wantArgs: []any{"ok"},
		},
		{
			name:     "postgres handles E-prefixed backslash-escaped string literals",
			dialect:  Postgres,
			query:    `SELECT E'escaped \' @ignored \\', e'lower \' @skip', @real`,
			vars:     map[string]any{"real": "ok"},
			wantSQL:  `SELECT E'escaped \' @ignored \\', e'lower \' @skip', $1`,
			wantArgs: []any{"ok"},
		},
		{
			name:     "identifier containing dollar signs does not trigger dollar-quote swallowing",
			dialect:  Postgres,
			query:    `SELECT a$b$c, @real FROM t`,
			vars:     map[string]any{"real": 7},
			wantSQL:  `SELECT a$b$c, $1 FROM t`,
			wantArgs: []any{7},
		},
		{
			name:     "non-postgres dialects do not treat $$ as dollar-quoted strings",
			dialect:  MySQL,
			query:    `SELECT $$ , @real`,
			vars:     map[string]any{"real": 9},
			wantSQL:  `SELECT $$ , ?`,
			wantArgs: []any{9},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			gotSQL, gotArgs, err := rewriteNamedParams(tt.query, tt.vars, tt.dialect)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got SQL=%q args=%v", gotSQL, gotArgs)
				}
				return
			}
			if err != nil {
				t.Fatalf("rewriteNamedParams() unexpected error: %v", err)
			}
			if gotSQL != tt.wantSQL {
				t.Errorf("SQL =\n  %s\nwant:\n  %s", gotSQL, tt.wantSQL)
			}
			if len(gotArgs) != len(tt.wantArgs) {
				t.Fatalf("args len = %d (%v), want %d (%v)", len(gotArgs), gotArgs, len(tt.wantArgs), tt.wantArgs)
			}
			for i := range tt.wantArgs {
				if gotArgs[i] != tt.wantArgs[i] {
					t.Errorf("args[%d] = %#v, want %#v", i, gotArgs[i], tt.wantArgs[i])
				}
			}
		})
	}
}

func TestBaseAdapter_BuildSearchQuery(t *testing.T) {
	t.Parallel()

	m := schema.NewModel("articles", "app_articles", "id")
	_ = m.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
	_ = m.AddField(schema.Field{Name: "title", DBName: "article_title", Type: schema.TypeString, Required: true})
	_ = m.AddField(schema.Field{Name: "body", Type: schema.TypeString})
	_ = m.AddField(schema.Field{Name: "summary", Type: schema.TypeString})
	_ = m.AddField(schema.Field{Name: "published", Type: schema.TypeBool})
	m.Indexes = append(m.Indexes, schema.Index{
		Name:   "ft_articles",
		Fields: []string{"title", "body"},
		Kind:   schema.IndexFullText,
	})

	q := adapter.SearchQuery{
		Model:  "articles",
		Query:  "modular auth",
		Fields: []string{"title", "body", "title"},
		Where:  []adapter.Condition{adapter.Eq("published", true)},
		Limit:  5,
		Offset: 10,
	}

	tests := []struct {
		name     string
		dialect  Dialect
		query    adapter.SearchQuery
		wantSQL  string
		wantArgs []any
	}{
		{
			name:     "PostgreSQL tsvector reuses $1 in ts_rank and deduplicates fields",
			dialect:  Postgres,
			query:    q,
			wantSQL:  `SELECT * FROM "app_articles" WHERE to_tsvector('simple', coalesce("article_title", '') || ' ' || coalesce("body", '')) @@ plainto_tsquery('simple', $1) AND "published" = $2 ORDER BY ts_rank(to_tsvector('simple', coalesce("article_title", '') || ' ' || coalesce("body", '')), plainto_tsquery('simple', $1)) DESC LIMIT 5 OFFSET 10`,
			wantArgs: []any{"modular auth", true},
		},
		{
			name:     "MySQL MATCH AGAINST when matching IndexFullText exists",
			dialect:  MySQL,
			query:    q,
			wantSQL:  "SELECT * FROM `app_articles` WHERE MATCH(`article_title`, `body`) AGAINST(? IN NATURAL LANGUAGE MODE) AND `published` = ? LIMIT 5 OFFSET 10",
			wantArgs: []any{"modular auth", true},
		},
		{
			name:    "MySQL falls back to escaped LIKE when columns lack matching IndexFullText",
			dialect: MySQL,
			query: adapter.SearchQuery{
				Model:  "articles",
				Query:  `100%_done\ok`,
				Fields: []string{"title", "summary"},
				Offset: 4,
			},
			wantSQL:  "SELECT * FROM `app_articles` WHERE (LOWER(`article_title`) LIKE LOWER(?) ESCAPE '\\\\' OR LOWER(`summary`) LIKE LOWER(?) ESCAPE '\\\\') LIMIT 18446744073709551615 OFFSET 4",
			wantArgs: []any{`%100\%\_done\\ok%`, `%100\%\_done\\ok%`},
		},
		{
			name:    "SQLite escapes LIKE wildcards and emits LIMIT -1 before OFFSET",
			dialect: SQLite,
			query: adapter.SearchQuery{
				Model:  "articles",
				Query:  `50%_off\now`,
				Fields: []string{"title", "body"},
				Where:  []adapter.Condition{adapter.Eq("published", true)},
				Offset: 10,
			},
			wantSQL:  `SELECT * FROM "app_articles" WHERE (LOWER("article_title") LIKE LOWER(?) ESCAPE '\' OR LOWER("body") LIKE LOWER(?) ESCAPE '\') AND "published" = ? LIMIT -1 OFFSET 10`,
			wantArgs: []any{`%50\%\_off\\now%`, `%50\%\_off\\now%`, true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ba := New(nil, tt.dialect)
			gotSQL, gotArgs, err := ba.buildSearchQuery(m, tt.query)
			if err != nil {
				t.Fatalf("buildSearchQuery() unexpected error: %v", err)
			}
			if gotSQL != tt.wantSQL {
				t.Errorf("SQL =\n  %s\nwant:\n  %s", gotSQL, tt.wantSQL)
			}
			if len(gotArgs) != len(tt.wantArgs) {
				t.Fatalf("args len = %d (%v), want %d (%v)", len(gotArgs), gotArgs, len(tt.wantArgs), tt.wantArgs)
			}
			for i := range tt.wantArgs {
				if gotArgs[i] != tt.wantArgs[i] {
					t.Errorf("args[%d] = %#v, want %#v", i, gotArgs[i], tt.wantArgs[i])
				}
			}
		})
	}
}

func TestBaseAdapter_SearchAndQueryRawWithMockDB(t *testing.T) {
	db := initMockDB(t)
	defer db.Close()

	ba := New(db, Postgres)
	if err := ba.RegisterSchema(t.Context(), sampleSchema()); err != nil {
		t.Fatalf("RegisterSchema failed: %v", err)
	}

	t.Run("Search rejects empty or whitespace-only Fields even when Query is blank", func(t *testing.T) {
		if _, err := ba.Search(t.Context(), adapter.SearchQuery{Model: "users", Query: "alice"}); err == nil {
			t.Fatal("expected error when SearchQuery.Fields is empty")
		}
		if _, err := ba.Search(t.Context(), adapter.SearchQuery{Model: "users", Query: "   ", Fields: []string{"  ", "\t"}}); err == nil {
			t.Fatal("expected error when SearchQuery.Fields contains only whitespace")
		}
	})

	t.Run("Search and QueryRaw return clean error on nil db instead of panicking", func(t *testing.T) {
		nilDBAdapter := New(nil, Postgres)
		if _, err := nilDBAdapter.Search(t.Context(), adapter.SearchQuery{Model: "users", Query: "alice", Fields: []string{"email"}}); err == nil {
			t.Fatal("expected error from Search on nil db")
		}
		if _, err := nilDBAdapter.Search(t.Context(), adapter.SearchQuery{Model: "users", Query: "", Fields: []string{"email"}}); err == nil {
			t.Fatal("expected error from blank-query Search on nil db")
		}
		if _, err := nilDBAdapter.QueryRaw(t.Context(), "SELECT 1", nil); err == nil {
			t.Fatal("expected error from QueryRaw on nil db")
		}
	})

	t.Run("Search with blank query delegates to FindMany", func(t *testing.T) {
		testDriver.reset()
		rows, err := ba.Search(t.Context(), adapter.SearchQuery{
			Model:  "users",
			Query:  "   ",
			Fields: []string{"email"},
			Where:  []adapter.Condition{adapter.Eq("id", "u-1")},
			Limit:  3,
		})
		if err != nil {
			t.Fatalf("Search blank query failed: %v", err)
		}
		if len(rows) != 1 {
			t.Fatalf("expected 1 row, got %d", len(rows))
		}
		rec, ok := testDriver.lastRecorded()
		if !ok {
			t.Fatal("expected recorded SQL query")
		}
		wantSQL := `SELECT * FROM "auth_users" WHERE "id" = $1 LIMIT 3`
		if rec.query != wantSQL {
			t.Errorf("delegated SQL = %q, want %q", rec.query, wantSQL)
		}
	})

	t.Run("Search with query executes full-text SQL", func(t *testing.T) {
		testDriver.reset()
		rows, err := ba.Search(t.Context(), adapter.SearchQuery{
			Model:  "users",
			Query:  "alice",
			Fields: []string{"email"},
		})
		if err != nil {
			t.Fatalf("Search failed: %v", err)
		}
		if len(rows) != 1 {
			t.Fatalf("expected 1 row, got %d", len(rows))
		}
		rec, ok := testDriver.lastRecorded()
		if !ok {
			t.Fatal("expected recorded SQL query")
		}
		if !strings.Contains(rec.query, "to_tsvector") || !strings.Contains(rec.query, "ts_rank") {
			t.Errorf("expected postgres full-text query, got %q", rec.query)
		}
	})

	t.Run("QueryRaw rejects blank query and missing params", func(t *testing.T) {
		if _, err := ba.QueryRaw(t.Context(), "   ", nil); err == nil {
			t.Fatal("expected error on blank QueryRaw")
		}
		if _, err := ba.QueryRaw(t.Context(), "SELECT * FROM auth_users WHERE id = @missing", nil); err == nil {
			t.Fatal("expected error on missing param in QueryRaw")
		}
	})

	t.Run("QueryRaw returns non-nil empty slice when no rows returned", func(t *testing.T) {
		testDriver.reset()
		testDriver.mu.Lock()
		testDriver.emptyResult = true
		testDriver.mu.Unlock()

		rows, err := ba.QueryRaw(t.Context(), "SELECT * FROM auth_users WHERE email = @email", map[string]any{"email": "none@example.com"})
		if err != nil {
			t.Fatalf("QueryRaw failed: %v", err)
		}
		if rows == nil || len(rows) != 0 {
			t.Fatalf("expected non-nil empty slice, got %#v", rows)
		}
	})

	t.Run("QueryRaw participates in active sqltx transaction", func(t *testing.T) {
		testDriver.reset()
		err := ba.Transaction(t.Context(), func(txCtx context.Context, tx adapter.Adapter) error {
			rawExec, ok := tx.(adapter.RawExecutor)
			if !ok {
				t.Fatal("expected transactional adapter to implement adapter.RawExecutor")
			}
			rows, qErr := rawExec.QueryRaw(txCtx, "SELECT * FROM auth_users WHERE id = @id", map[string]any{"id": "u-1"})
			if qErr != nil {
				return qErr
			}
			if len(rows) != 1 || rows[0]["id"] != "u-1" {
				t.Errorf("unexpected QueryRaw rows: %+v", rows)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("Transaction with QueryRaw failed: %v", err)
		}

		rec, ok := testDriver.lastRecorded()
		if !ok {
			t.Fatal("expected recorded QueryRaw call")
		}
		if !rec.inTx {
			t.Error("expected QueryRaw inside Transaction to execute on active sql.Tx")
		}
		if rec.query != "SELECT * FROM auth_users WHERE id = $1" {
			t.Errorf("rewritten query = %q", rec.query)
		}
		if len(rec.args) != 1 || rec.args[0] != "u-1" {
			t.Errorf("recorded args = %#v, want [u-1]", rec.args)
		}
	})
}
