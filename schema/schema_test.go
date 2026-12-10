package schema_test

import (
	"errors"
	"testing"

	"github.com/BladiCreator/go-modular-auth/schema"
)

func TestDefaultCoreSchema(t *testing.T) {
	s, err := schema.DefaultCoreSchema()
	if err != nil {
		t.Fatalf("DefaultCoreSchema() error = %v", err)
	}

	expectedModels := []string{
		schema.ModelUsers,
		schema.ModelAccounts,
		schema.ModelCredentials,
		schema.ModelSessions,
		schema.ModelVerifications,
	}

	models := s.Models()
	for _, expected := range expectedModels {
		if _, ok := models[expected]; !ok {
			t.Errorf("expected model %q was not found in schema", expected)
		}
	}
}

func TestExtendModel(t *testing.T) {
	s, err := schema.DefaultCoreSchema()
	if err != nil {
		t.Fatalf("DefaultCoreSchema() error = %v", err)
	}

	// Plugins extend users with 2FA and role
	err = s.ExtendModel(schema.ModelUsers,
		schema.Field{Name: "two_factor_enabled", DBName: "two_factor_enabled", Type: schema.TypeBool, Default: false},
		schema.Field{Name: "role", DBName: "role", Type: schema.TypeString, Default: "user"},
	)
	if err != nil {
		t.Fatalf("ExtendModel failed: %v", err)
	}

	userModel, ok := s.GetModel(schema.ModelUsers)
	if !ok {
		t.Fatal("users model not found")
	}

	if f, found := userModel.GetField("two_factor_enabled"); !found || f.Type != schema.TypeBool {
		t.Errorf("field two_factor_enabled was not properly added: %+v", f)
	}

	if f, found := userModel.GetField("role"); !found || f.Type != schema.TypeString {
		t.Errorf("field role was not properly added: %+v", f)
	}

	// Test collision detection: trying to add duplicate field
	err = s.ExtendModel(schema.ModelUsers, schema.Field{Name: "email", Type: schema.TypeString})
	if !errors.Is(err, schema.ErrFieldExists) {
		t.Errorf("expected ErrFieldExists on duplicate field, got: %v", err)
	}

	// Test nonexistent model
	err = s.ExtendModel("nonexistent", schema.Field{Name: "test", Type: schema.TypeString})
	if !errors.Is(err, schema.ErrModelNotFound) {
		t.Errorf("expected ErrModelNotFound, got: %v", err)
	}
}

func TestSchemaValidation(t *testing.T) {
	t.Run("valid custom model with reference", func(t *testing.T) {
		s, err := schema.DefaultCoreSchema()
		if err != nil {
			t.Fatalf("failed to get default schema: %v", err)
		}

		customModel := schema.NewModel("two_factors", "two_factors", "id")
		_ = customModel.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
		_ = customModel.AddField(schema.Field{
			Name:     "user_id",
			Type:     schema.TypeString,
			Required: true,
			References: &schema.Reference{
				Model:    schema.ModelUsers,
				Field:    "id",
				OnDelete: "CASCADE",
			},
		})
		_ = customModel.AddField(schema.Field{Name: "secret", Type: schema.TypeString, Required: true})

		if err := s.AddModel(customModel); err != nil {
			t.Fatalf("AddModel failed: %v", err)
		}

		if err := s.Validate(); err != nil {
			t.Fatalf("Validate failed on valid custom model: %v", err)
		}
	})

	t.Run("reference to nonexistent model fails", func(t *testing.T) {
		s := schema.New()
		m := schema.NewModel("items", "items", "id")
		_ = m.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
		_ = m.AddField(schema.Field{
			Name: "user_id",
			Type: schema.TypeString,
			References: &schema.Reference{
				Model: "nonexistent",
				Field: "id",
			},
		})
		_ = s.AddModel(m)

		err := s.Validate()
		if !errors.Is(err, schema.ErrInvalidReference) {
			t.Errorf("expected ErrInvalidReference, got: %v", err)
		}
	})

	t.Run("missing primary key fails validation", func(t *testing.T) {
		s := schema.New()
		m := schema.NewModel("items", "items", "id")
		// Not adding "id" field
		_ = s.AddModel(m)

		err := s.Validate()
		if !errors.Is(err, schema.ErrInvalidModel) {
			t.Errorf("expected ErrInvalidModel for missing PK field, got: %v", err)
		}
	})
}

func TestCloneIsolation(t *testing.T) {
	s, _ := schema.DefaultCoreSchema()
	cloned := s.Clone()

	_ = cloned.ExtendModel(schema.ModelUsers, schema.Field{Name: "extra", Type: schema.TypeString})

	origUser, _ := s.GetModel(schema.ModelUsers)
	if _, found := origUser.GetField("extra"); found {
		t.Error("modifying cloned schema mutated the original schema")
	}
}

func TestDialectConstants(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		got  string
		want string
	}{
		{name: "postgres", got: schema.DialectPostgres, want: "postgres"},
		{name: "mysql", got: schema.DialectMySQL, want: "mysql"},
		{name: "sqlite", got: schema.DialectSQLite, want: "sqlite"},
		{name: "surrealdb", got: schema.DialectSurrealDB, want: "surrealdb"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.got != tt.want {
				t.Errorf("dialect constant = %q, want %q", tt.got, tt.want)
			}
		})
	}
}

func TestIndexKind_IsValid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		kind schema.IndexKind
		want bool
	}{
		{name: "zero value btree", kind: "", want: true},
		{name: "explicit btree", kind: schema.IndexBTree, want: true},
		{name: "fulltext", kind: schema.IndexFullText, want: true},
		{name: "hash", kind: schema.IndexHash, want: true},
		{name: "unknown kind", kind: schema.IndexKind("gin"), want: false},
		{name: "uppercase invalid", kind: schema.IndexKind("FULLTEXT"), want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.kind.IsValid(); got != tt.want {
				t.Errorf("IndexKind(%q).IsValid() = %v, want %v", tt.kind, got, tt.want)
			}
		})
	}
}

func TestDialectDDL(t *testing.T) {
	t.Parallel()

	t.Run("model normalizes dialect, ignores blanks, and returns defensive copies", func(t *testing.T) {
		t.Parallel()

		m := schema.NewModel("articles", "articles", "id")
		m.AddDialectDDL("  SurrealDB ", "  DEFINE EVENT audit ON TABLE articles WHEN $event = 'CREATE' THEN {};  ", "", "   \t\n ")
		m.AddDialectDDL("surrealdb", "DEFINE FIELD computed_slug ON TABLE articles VALUE string::lowercase(title);")
		m.AddDialectDDL("   ", "IGNORED STATEMENT")

		got := m.DialectDDL("SURREALDB")
		if len(got) != 2 {
			t.Fatalf("DialectDDL length = %d, want 2 (%v)", len(got), got)
		}
		if got[0] != "DEFINE EVENT audit ON TABLE articles WHEN $event = 'CREATE' THEN {};" {
			t.Errorf("got[0] = %q", got[0])
		}
		if got[1] != "DEFINE FIELD computed_slug ON TABLE articles VALUE string::lowercase(title);" {
			t.Errorf("got[1] = %q", got[1])
		}

		// Mutating returned slice must not mutate model state.
		got[0] = "MUTATED"
		again := m.DialectDDL(schema.DialectSurrealDB)
		if again[0] == "MUTATED" {
			t.Error("mutating returned slice from Model.DialectDDL leaked into model")
		}

		// Unknown or blank dialect returns empty non-nil slice.
		empty := m.DialectDDL(schema.DialectPostgres)
		if empty == nil || len(empty) != 0 {
			t.Errorf("expected empty non-nil slice for unregistered dialect, got %#v", empty)
		}

		// Model.Clone must isolate dialectDDL and index fields.
		m.Indexes = append(m.Indexes, schema.Index{
			Name:   "idx_title",
			Fields: []string{"title"},
			Kind:   schema.IndexFullText,
		})
		cloned := m.Clone()
		cloned.AddDialectDDL(schema.DialectSurrealDB, "DEFINE EVENT extra ON TABLE articles THEN {};")
		cloned.Indexes[0].Fields[0] = "mutated_field"

		if len(m.DialectDDL(schema.DialectSurrealDB)) != 2 {
			t.Errorf("modifying cloned model DialectDDL mutated original")
		}
		if m.Indexes[0].Fields[0] != "title" {
			t.Errorf("modifying cloned model Index.Fields mutated original")
		}
	})

	t.Run("zero-value model handles AddDialectDDL and DialectDDL safely", func(t *testing.T) {
		t.Parallel()

		var nilModel *schema.Model
		nilModel.AddDialectDDL(schema.DialectPostgres, "SELECT 1;") // must not panic
		if got := nilModel.DialectDDL(schema.DialectPostgres); got == nil || len(got) != 0 {
			t.Errorf("expected empty slice on nil model, got %#v", got)
		}

		m := &schema.Model{Name: "raw", TableName: "raw", PrimaryKey: "id"}
		if got := m.DialectDDL(schema.DialectPostgres); got == nil || len(got) != 0 {
			t.Errorf("expected empty slice on zero-value model, got %#v", got)
		}
		m.AddDialectDDL(schema.DialectPostgres, "CREATE EXTENSION IF NOT EXISTS pgcrypto;")
		if got := m.DialectDDL("postgres"); len(got) != 1 {
			t.Fatalf("expected 1 statement, got %v", got)
		}
	})

	t.Run("schema DialectDDL, ExtendModelDialectDDL, and Clone isolation", func(t *testing.T) {
		t.Parallel()

		s := schema.New()
		m := schema.NewModel("articles", "articles", "id")
		_ = m.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
		_ = s.AddModel(m)

		s.AddDialectDDL(" PostgreS ", "CREATE EXTENSION IF NOT EXISTS pg_trgm;", "   ")
		s.AddDialectDDL("   ", "SHOULD BE IGNORED")

		if err := s.ExtendModelDialectDDL("articles", " SurrealDB ", "DEFINE EVENT on_article ON TABLE articles THEN {};", " "); err != nil {
			t.Fatalf("ExtendModelDialectDDL failed: %v", err)
		}

		err := s.ExtendModelDialectDDL("missing_model", schema.DialectPostgres, "SELECT 1;")
		if !errors.Is(err, schema.ErrModelNotFound) {
			t.Errorf("expected ErrModelNotFound, got %v", err)
		}

		schemaDDL := s.DialectDDL(schema.DialectPostgres)
		if len(schemaDDL) != 1 || schemaDDL[0] != "CREATE EXTENSION IF NOT EXISTS pg_trgm;" {
			t.Fatalf("unexpected schema DialectDDL: %v", schemaDDL)
		}
		schemaDDL[0] = "MUTATED"
		if s.DialectDDL(schema.DialectPostgres)[0] == "MUTATED" {
			t.Error("mutating Schema.DialectDDL slice leaked into schema")
		}

		storedModel, ok := s.GetModel("articles")
		if !ok {
			t.Fatal("expected articles model")
		}
		if got := storedModel.DialectDDL(schema.DialectSurrealDB); len(got) != 1 {
			t.Fatalf("expected 1 model dialect DDL statement, got %v", got)
		}

		cloned := s.Clone()
		cloned.AddDialectDDL(schema.DialectPostgres, "CREATE EXTENSION IF NOT EXISTS citext;")
		_ = cloned.ExtendModelDialectDDL("articles", schema.DialectSurrealDB, "DEFINE EVENT second ON TABLE articles THEN {};")

		if len(s.DialectDDL(schema.DialectPostgres)) != 1 {
			t.Error("mutating cloned schema DialectDDL leaked into original schema")
		}
		origModel, _ := s.GetModel("articles")
		if len(origModel.DialectDDL(schema.DialectSurrealDB)) != 1 {
			t.Error("mutating cloned model DialectDDL leaked into original schema")
		}
	})
}

func TestSchemaValidation_IndexKinds(t *testing.T) {
	t.Parallel()

	newBaseModel := func(indexes ...schema.Index) *schema.Model {
		m := schema.NewModel("articles", "articles", "id")
		_ = m.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
		_ = m.AddField(schema.Field{Name: "title", Type: schema.TypeString, Required: true})
		_ = m.AddField(schema.Field{Name: "body", Type: schema.TypeString})
		_ = m.AddField(schema.Field{Name: "views", Type: schema.TypeInt64})
		m.Indexes = append(m.Indexes, indexes...)
		return m
	}

	tests := []struct {
		name    string
		idx     schema.Index
		wantErr error
	}{
		{
			name: "default btree index is valid",
			idx:  schema.Index{Name: "idx_title", Fields: []string{"title"}},
		},
		{
			name: "valid single-field fulltext index",
			idx:  schema.Index{Name: "ft_title", Fields: []string{"title"}, Kind: schema.IndexFullText},
		},
		{
			name: "valid multi-field fulltext index",
			idx:  schema.Index{Name: "ft_search", Fields: []string{"title", "body"}, Kind: schema.IndexFullText},
		},
		{
			name: "valid single-field hash index",
			idx:  schema.Index{Name: "hash_title", Fields: []string{"title"}, Kind: schema.IndexHash},
		},
		{
			name:    "invalid index kind fails",
			idx:     schema.Index{Name: "bad_kind", Fields: []string{"title"}, Kind: schema.IndexKind("bitmap")},
			wantErr: schema.ErrInvalidModel,
		},
		{
			name:    "fulltext with empty fields fails",
			idx:     schema.Index{Name: "ft_empty", Fields: []string{}, Kind: schema.IndexFullText},
			wantErr: schema.ErrInvalidModel,
		},
		{
			name:    "fulltext with unique true fails",
			idx:     schema.Index{Name: "ft_unique", Fields: []string{"title"}, Unique: true, Kind: schema.IndexFullText},
			wantErr: schema.ErrInvalidModel,
		},
		{
			name:    "fulltext on non-string field fails",
			idx:     schema.Index{Name: "ft_int", Fields: []string{"title", "views"}, Kind: schema.IndexFullText},
			wantErr: schema.ErrInvalidModel,
		},
		{
			name:    "fulltext on nonexistent field fails",
			idx:     schema.Index{Name: "ft_missing", Fields: []string{"missing"}, Kind: schema.IndexFullText},
			wantErr: schema.ErrInvalidModel,
		},
		{
			name:    "hash with empty fields fails",
			idx:     schema.Index{Name: "hash_empty", Fields: []string{}, Kind: schema.IndexHash},
			wantErr: schema.ErrInvalidModel,
		},
		{
			name:    "hash with multiple fields fails",
			idx:     schema.Index{Name: "hash_multi", Fields: []string{"title", "body"}, Kind: schema.IndexHash},
			wantErr: schema.ErrInvalidModel,
		},
		{
			name:    "hash with unique true fails",
			idx:     schema.Index{Name: "hash_unique", Fields: []string{"title"}, Unique: true, Kind: schema.IndexHash},
			wantErr: schema.ErrInvalidModel,
		},
		{
			name:    "hash on nonexistent field fails",
			idx:     schema.Index{Name: "hash_missing", Fields: []string{"missing"}, Kind: schema.IndexHash},
			wantErr: schema.ErrInvalidModel,
		},
		{
			name:    "empty index name fails",
			idx:     schema.Index{Name: "   ", Fields: []string{"title"}},
			wantErr: schema.ErrInvalidModel,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := schema.New()
			if err := s.AddModel(newBaseModel(tt.idx)); err != nil {
				t.Fatalf("AddModel failed: %v", err)
			}
			err := s.Validate()
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("Validate() unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("Validate() error = %v, want errors.Is(_, %v)", err, tt.wantErr)
			}
		})
	}

	t.Run("duplicate index names within same model fail", func(t *testing.T) {
		t.Parallel()
		s := schema.New()
		m := newBaseModel(
			schema.Index{Name: "idx_dup", Fields: []string{"title"}},
			schema.Index{Name: "idx_dup", Fields: []string{"body"}},
		)
		if err := s.AddModel(m); err != nil {
			t.Fatalf("AddModel failed: %v", err)
		}
		if err := s.Validate(); !errors.Is(err, schema.ErrInvalidModel) {
			t.Errorf("Validate() error = %v, want ErrInvalidModel", err)
		}
	})
}
