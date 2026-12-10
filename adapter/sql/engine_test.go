package sqladapter_test

import (
	"testing"

	"github.com/BladiCreator/go-modular-auth/adapter"
	sqladapter "github.com/BladiCreator/go-modular-auth/adapter/sql"
	"github.com/BladiCreator/go-modular-auth/schema"
)

var (
	_ adapter.Searcher    = (*sqladapter.BaseAdapter)(nil)
	_ adapter.RawExecutor = (*sqladapter.BaseAdapter)(nil)
)

func TestDialects_PlaceholdersAndQuotes(t *testing.T) {
	pg := sqladapter.Postgres
	if pg.Placeholder(1) != "$1" || pg.Placeholder(2) != "$2" {
		t.Errorf("postgres placeholder mismatch: %v", pg.Placeholder(1))
	}
	if pg.Quote("users") != `"users"` {
		t.Errorf("postgres quote mismatch: %v", pg.Quote("users"))
	}

	sqlite := sqladapter.SQLite
	if sqlite.Placeholder(1) != "?" {
		t.Errorf("sqlite placeholder mismatch: %v", sqlite.Placeholder(1))
	}
	if sqlite.Quote("users") != `"users"` {
		t.Errorf("sqlite quote mismatch: %v", sqlite.Quote("users"))
	}

	mysql := sqladapter.MySQL
	if mysql.Placeholder(1) != "?" {
		t.Errorf("mysql placeholder mismatch: %v", mysql.Placeholder(1))
	}
	if mysql.Quote("users") != "`users`" {
		t.Errorf("mysql quote mismatch: %v", mysql.Quote("users"))
	}
}

func TestDialects_DataTypes(t *testing.T) {
	if sqladapter.Postgres.DataType(schema.TypeTime) != "TIMESTAMPTZ" {
		t.Errorf("expected TIMESTAMPTZ for Postgres time")
	}
	if sqladapter.SQLite.DataType(schema.TypeTime) != "DATETIME" {
		t.Errorf("expected DATETIME for SQLite time")
	}
	if sqladapter.MySQL.DataType(schema.TypeTime) != "DATETIME(6)" {
		t.Errorf("expected DATETIME(6) for MySQL time")
	}
}

func TestBaseAdapter_ExportSchema(t *testing.T) {
	s := schema.New()
	mUsers := schema.NewModel("users", "users", "id")
	_ = mUsers.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
	_ = mUsers.AddField(schema.Field{Name: "email", Type: schema.TypeString, Required: true, Unique: true})
	_ = mUsers.AddField(schema.Field{Name: "age", Type: schema.TypeInt64})
	mUsers.Indexes = append(mUsers.Indexes, schema.Index{Name: "idx_users_age", Fields: []string{"age"}})
	_ = s.AddModel(mUsers)

	tests := []struct {
		name        string
		dialect     sqladapter.Dialect
		expectedSub string
		expectedIdx string
	}{
		{
			name:        "PostgreSQL",
			dialect:     sqladapter.Postgres,
			expectedSub: `CREATE TABLE IF NOT EXISTS "users" ("id" VARCHAR(255) PRIMARY KEY, "age" BIGINT, "email" VARCHAR(255) NOT NULL UNIQUE)`,
			expectedIdx: `CREATE INDEX IF NOT EXISTS "idx_users_age" ON "users" ("age")`,
		},
		{
			name:        "SQLite",
			dialect:     sqladapter.SQLite,
			expectedSub: `CREATE TABLE IF NOT EXISTS "users" ("id" TEXT PRIMARY KEY, "age" INTEGER, "email" TEXT NOT NULL UNIQUE)`,
			expectedIdx: `CREATE INDEX IF NOT EXISTS "idx_users_age" ON "users" ("age")`,
		},
		{
			name:        "MySQL",
			dialect:     sqladapter.MySQL,
			expectedSub: "CREATE TABLE IF NOT EXISTS `users` (`id` VARCHAR(255) PRIMARY KEY, `age` BIGINT, `email` VARCHAR(255) NOT NULL UNIQUE)",
			expectedIdx: "CREATE INDEX IF NOT EXISTS `idx_users_age` ON `users` (`age`)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ba := sqladapter.New(nil, tt.dialect)

			// 1. Should error when no schema registered
			if _, err := ba.ExportSchema(t.Context()); err == nil {
				t.Fatal("expected error when exporting without schema")
			}

			if err := ba.RegisterSchema(t.Context(), s); err != nil {
				t.Fatalf("RegisterSchema failed: %v", err)
			}

			stmts1, err := ba.ExportSchema(t.Context())
			if err != nil {
				t.Fatalf("ExportSchema failed: %v", err)
			}

			// Determinism check
			stmts2, err := ba.ExportSchema(t.Context())
			if err != nil {
				t.Fatalf("second ExportSchema failed: %v", err)
			}
			if len(stmts1) != len(stmts2) {
				t.Fatalf("length mismatch: %d vs %d", len(stmts1), len(stmts2))
			}
			for i := range stmts1 {
				if stmts1[i] != stmts2[i] {
					t.Fatalf("non-deterministic output at %d: %q vs %q", i, stmts1[i], stmts2[i])
				}
			}

			if len(stmts1) != 2 {
				t.Fatalf("expected 2 statements (CREATE TABLE + CREATE INDEX), got %d: %v", len(stmts1), stmts1)
			}
			if stmts1[0] != tt.expectedSub {
				t.Errorf("expected table DDL:\n%s\ngot:\n%s", tt.expectedSub, stmts1[0])
			}
			if stmts1[1] != tt.expectedIdx {
				t.Errorf("expected index DDL:\n%s\ngot:\n%s", tt.expectedIdx, stmts1[1])
			}
		})
	}
}

func TestBaseAdapter_ExportSchema_DialectDDLAndIndexKinds(t *testing.T) {
	t.Parallel()

	s := schema.New()
	s.AddDialectDDL(schema.DialectPostgres, "CREATE EXTENSION IF NOT EXISTS pg_trgm;")
	s.AddDialectDDL(schema.DialectMySQL, "SET sql_mode = 'STRICT_TRANS_TABLES';")
	s.AddDialectDDL(schema.DialectSurrealDB, "DEFINE ANALYZER custom TOKENIZERS blank;")

	articles := schema.NewModel("articles", "app_articles", "id")
	_ = articles.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
	_ = articles.AddField(schema.Field{Name: "title", DBName: "article_title", Type: schema.TypeString, Required: true})
	_ = articles.AddField(schema.Field{Name: "body", Type: schema.TypeString})
	_ = articles.AddField(schema.Field{Name: "slug", Type: schema.TypeString, Required: true})
	articles.Indexes = append(articles.Indexes,
		schema.Index{
			Name:   "idx_articles_ft",
			Fields: []string{"title", "body"},
			Kind:   schema.IndexFullText,
		},
		schema.Index{
			Name:   "idx_articles_slug_hash",
			Fields: []string{"slug"},
			Kind:   schema.IndexHash,
		},
	)
	articles.AddDialectDDL(schema.DialectPostgres, `CREATE TRIGGER trg_articles_audit AFTER INSERT ON "app_articles" FOR EACH ROW EXECUTE FUNCTION audit_fn();`)
	articles.AddDialectDDL(schema.DialectSQLite, `CREATE TRIGGER trg_articles_sqlite AFTER INSERT ON "app_articles" BEGIN SELECT 1; END;`)
	_ = s.AddModel(articles)

	tests := []struct {
		name      string
		dialect   sqladapter.Dialect
		wantStmts []string
	}{
		{
			name:    "PostgreSQL emits schema DDL, GIN tsvector fulltext, USING HASH, and model DDL",
			dialect: sqladapter.Postgres,
			wantStmts: []string{
				"CREATE EXTENSION IF NOT EXISTS pg_trgm;",
				`CREATE TABLE IF NOT EXISTS "app_articles" ("id" VARCHAR(255) PRIMARY KEY, "body" VARCHAR(255), "slug" VARCHAR(255) NOT NULL, "article_title" VARCHAR(255) NOT NULL)`,
				`CREATE INDEX IF NOT EXISTS "idx_articles_ft" ON "app_articles" USING GIN (to_tsvector('simple', coalesce("article_title", '') || ' ' || coalesce("body", '')))`,
				`CREATE INDEX IF NOT EXISTS "idx_articles_slug_hash" ON "app_articles" USING HASH ("slug")`,
				`CREATE TRIGGER trg_articles_audit AFTER INSERT ON "app_articles" FOR EACH ROW EXECUTE FUNCTION audit_fn();`,
			},
		},
		{
			name:    "MySQL emits schema DDL, FULLTEXT INDEX, trailing USING HASH without IF NOT EXISTS, and skips other dialects",
			dialect: sqladapter.MySQL,
			wantStmts: []string{
				"SET sql_mode = 'STRICT_TRANS_TABLES';",
				"CREATE TABLE IF NOT EXISTS `app_articles` (`id` VARCHAR(255) PRIMARY KEY, `body` VARCHAR(255), `slug` VARCHAR(255) NOT NULL, `article_title` VARCHAR(255) NOT NULL)",
				"CREATE FULLTEXT INDEX `idx_articles_ft` ON `app_articles` (`article_title`, `body`)",
				"CREATE INDEX `idx_articles_slug_hash` ON `app_articles` (`slug`) USING HASH",
			},
		},
		{
			name:    "SQLite falls back to standard indexes and emits sqlite model DDL",
			dialect: sqladapter.SQLite,
			wantStmts: []string{
				`CREATE TABLE IF NOT EXISTS "app_articles" ("id" TEXT PRIMARY KEY, "body" TEXT, "slug" TEXT NOT NULL, "article_title" TEXT NOT NULL)`,
				`CREATE INDEX IF NOT EXISTS "idx_articles_ft" ON "app_articles" ("article_title", "body")`,
				`CREATE INDEX IF NOT EXISTS "idx_articles_slug_hash" ON "app_articles" ("slug")`,
				`CREATE TRIGGER trg_articles_sqlite AFTER INSERT ON "app_articles" BEGIN SELECT 1; END;`,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ba := sqladapter.New(nil, tt.dialect)
			if err := ba.RegisterSchema(t.Context(), s); err != nil {
				t.Fatalf("RegisterSchema failed: %v", err)
			}

			got, err := ba.ExportSchema(t.Context())
			if err != nil {
				t.Fatalf("ExportSchema failed: %v", err)
			}
			if len(got) != len(tt.wantStmts) {
				t.Fatalf("ExportSchema returned %d statements, want %d:\ngot:  %#v\nwant: %#v", len(got), len(tt.wantStmts), got, tt.wantStmts)
			}
			for i := range tt.wantStmts {
				if got[i] != tt.wantStmts[i] {
					t.Errorf("stmt[%d] =\n  %s\nwant:\n  %s", i, got[i], tt.wantStmts[i])
				}
			}
		})
	}
}

func TestBaseAdapter_Engine(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		dialect sqladapter.Dialect
		want    string
	}{
		{name: "postgres", dialect: sqladapter.Postgres, want: schema.DialectPostgres},
		{name: "mysql", dialect: sqladapter.MySQL, want: schema.DialectMySQL},
		{name: "sqlite", dialect: sqladapter.SQLite, want: schema.DialectSQLite},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ba := sqladapter.New(nil, tt.dialect)
			if got := ba.Engine(); got != tt.want {
				t.Errorf("Engine() = %q, want %q", got, tt.want)
			}
		})
	}
}
