//go:build integration

package surrealdb_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/BladiCreator/go-modular-auth/adapter"
	"github.com/BladiCreator/go-modular-auth/adapter/bridge"
	"github.com/BladiCreator/go-modular-auth/adapters/surrealdb"
	"github.com/BladiCreator/go-modular-auth/schema"
	"github.com/BladiCreator/go-modular-auth/store"
	"github.com/BladiCreator/go-modular-auth/user"
	surreal "github.com/surrealdb/surrealdb.go"
)

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func setupIntegrationAdapter(t *testing.T) *surrealdb.Adapter {
	t.Helper()
	endpoint := os.Getenv("SURREALDB_TEST_URL")
	if endpoint == "" {
		t.Skip("SURREALDB_TEST_URL not set; skipping SurrealDB integration tests")
	}

	ctx := context.Background()
	ns := envOrDefault("SURREALDB_TEST_NS", "gma_integration")
	dbName := fmt.Sprintf("auth_test_%d", time.Now().UnixNano())

	ad, err := surrealdb.NewFromConfig(ctx, surrealdb.Config{
		Endpoint:  endpoint,
		Namespace: ns,
		Database:  dbName,
		Username:  envOrDefault("SURREALDB_TEST_USER", "root"),
		Password:  envOrDefault("SURREALDB_TEST_PASS", "root"),
		Timeout:   15 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewFromConfig failed: %v", err)
	}

	t.Cleanup(func() {
		_, _ = surreal.Query[any](ctx, ad.DB(), fmt.Sprintf("REMOVE DATABASE IF EXISTS %s;", dbName), nil)
		_ = ad.Close(ctx)
	})

	s := schema.New()

	users := schema.NewModel(schema.ModelUsers, "users", "id")
	_ = users.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
	_ = users.AddField(schema.Field{Name: "email", Type: schema.TypeString, Required: true, Unique: true})
	_ = users.AddField(schema.Field{Name: "email_verified", Type: schema.TypeBool, Required: true, Default: false})
	_ = users.AddField(schema.Field{Name: "created_at", Type: schema.TypeTime, Required: true})
	_ = users.AddField(schema.Field{Name: "updated_at", Type: schema.TypeTime, Required: true})
	if err := s.AddModel(users); err != nil {
		t.Fatalf("AddModel users: %v", err)
	}

	passkeys := schema.NewModel("passkeys", "user_passkeys", "id")
	_ = passkeys.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
	_ = passkeys.AddField(schema.Field{
		Name:     "user_id",
		Type:     schema.TypeString,
		Required: true,
		Indexed:  true,
		References: &schema.Reference{
			Model:    schema.ModelUsers,
			Field:    "id",
			OnDelete: "CASCADE",
		},
	})
	_ = passkeys.AddField(schema.Field{Name: "public_key", Type: schema.TypeBytes, Required: true})
	_ = passkeys.AddField(schema.Field{Name: "created_at", Type: schema.TypeTime, Required: true})
	if err := s.AddModel(passkeys); err != nil {
		t.Fatalf("AddModel passkeys: %v", err)
	}

	states := schema.NewModel("oauth_states", "auth_oauth_states", "state")
	_ = states.AddField(schema.Field{Name: "state", Type: schema.TypeString, Required: true})
	_ = states.AddField(schema.Field{Name: "provider", Type: schema.TypeString, Required: true})
	_ = states.AddField(schema.Field{Name: "redirectURI", DBName: "redirect_uri", Type: schema.TypeString, Required: true})
	if err := s.AddModel(states); err != nil {
		t.Fatalf("AddModel oauth_states: %v", err)
	}

	auditLogs := schema.NewModel("audit_logs", "audit_logs", "id")
	_ = auditLogs.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
	_ = auditLogs.AddField(schema.Field{Name: "article_id", Type: schema.TypeString, Required: true})
	_ = auditLogs.AddField(schema.Field{Name: "action", Type: schema.TypeString, Required: true})
	if err := s.AddModel(auditLogs); err != nil {
		t.Fatalf("AddModel audit_logs: %v", err)
	}

	articles := schema.NewModel("articles", "articles", "id")
	_ = articles.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
	_ = articles.AddField(schema.Field{Name: "title", Type: schema.TypeString, Required: true})
	_ = articles.AddField(schema.Field{Name: "body", Type: schema.TypeString, Required: true})
	_ = articles.AddField(schema.Field{Name: "published", Type: schema.TypeBool, Required: true})
	articles.Indexes = append(articles.Indexes, schema.Index{
		Name:   "ft_articles",
		Fields: []string{"title", "body"},
		Kind:   schema.IndexFullText,
	})
	articles.AddDialectDDL(
		schema.DialectSurrealDB,
		`DEFINE EVENT IF NOT EXISTS article_created_audit ON TABLE articles WHEN $event = "CREATE" THEN (CREATE audit_logs SET article_id = <string>$after.id, action = "created");`,
	)
	if err := s.AddModel(articles); err != nil {
		t.Fatalf("AddModel articles: %v", err)
	}

	if err := ad.RegisterSchema(ctx, s); err != nil {
		t.Fatalf("RegisterSchema: %v", err)
	}
	if err := ad.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	return ad
}

func TestSurrealDBIntegrationSuite(t *testing.T) {
	ad := setupIntegrationAdapter(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	t.Run("CRUD, custom PK, OpIn, OpLike, and unique conflict", func(t *testing.T) {
		created, err := ad.Create(ctx, "oauth_states", map[string]any{
			"state":       "st_int_1",
			"provider":    "github",
			"redirectURI": "https://app.example.com/callback",
		})
		if err != nil {
			t.Fatalf("Create custom PK: %v", err)
		}
		if created["state"] != "st_int_1" || created["redirectURI"] != "https://app.example.com/callback" {
			t.Fatalf("unexpected created state: %+v", created)
		}

		_, err = ad.Create(ctx, "oauth_states", map[string]any{
			"state":       "st_int_2",
			"provider":    "gitlab",
			"redirectURI": "https://app.example.com/gitlab",
		})
		if err != nil {
			t.Fatalf("Create second custom PK: %v", err)
		}

		found, err := ad.FindOne(ctx, "oauth_states", []adapter.Condition{
			adapter.Eq("state", "st_int_1"),
		})
		if err != nil {
			t.Fatalf("FindOne custom PK: %v", err)
		}
		if found["provider"] != "github" {
			t.Errorf("FindOne provider = %v, want github", found["provider"])
		}

		inRows, err := ad.FindMany(ctx, adapter.Query{
			Model: "oauth_states",
			Where: []adapter.Condition{
				adapter.In("state", []string{"st_int_1", "st_int_2"}),
				{Field: "provider", Operator: adapter.OpLike, Value: "git%"},
			},
		})
		if err != nil {
			t.Fatalf("FindMany OpIn/OpLike: %v", err)
		}
		if len(inRows) != 2 {
			t.Errorf("expected 2 matching rows, got %d", len(inRows))
		}

		updCount, err := ad.Update(ctx, "oauth_states",
			[]adapter.Condition{adapter.Eq("state", "st_int_1")},
			map[string]any{"redirectURI": "https://app.example.com/updated"},
		)
		if err != nil || updCount != 1 {
			t.Fatalf("Update custom PK = (%d, %v), want (1, nil)", updCount, err)
		}

		// Multi-row Delete using RETURN $before.id AS id
		bulkDelCount, err := ad.Delete(ctx, "oauth_states", []adapter.Condition{
			{Field: "provider", Operator: adapter.OpLike, Value: "git%"},
		})
		if err != nil || bulkDelCount != 2 {
			t.Fatalf("Bulk Delete = (%d, %v), want (2, nil)", bulkDelCount, err)
		}

		// Verify unique index conflicts on both Create and Update
		_, err = ad.Create(ctx, schema.ModelUsers, map[string]any{
			"id":             "usr_u1",
			"email":          "unique@example.com",
			"email_verified": false,
			"created_at":     now,
			"updated_at":     now,
		})
		if err != nil {
			t.Fatalf("Create usr_u1: %v", err)
		}
		_, err = ad.Create(ctx, schema.ModelUsers, map[string]any{
			"id":             "usr_u2",
			"email":          "unique@example.com",
			"email_verified": false,
			"created_at":     now,
			"updated_at":     now,
		})
		if !errors.Is(err, adapter.ErrConflict) {
			t.Errorf("Create duplicate email err = %v, want ErrConflict", err)
		}

		_, err = ad.Create(ctx, schema.ModelUsers, map[string]any{
			"id":             "usr_u3",
			"email":          "other@example.com",
			"email_verified": false,
			"created_at":     now,
			"updated_at":     now,
		})
		if err != nil {
			t.Fatalf("Create usr_u3: %v", err)
		}
		_, err = ad.Update(ctx, schema.ModelUsers,
			[]adapter.Condition{adapter.Eq("id", "usr_u3")},
			map[string]any{"email": "unique@example.com"},
		)
		if !errors.Is(err, adapter.ErrConflict) {
			t.Errorf("Update duplicate email err = %v, want ErrConflict", err)
		}
	})

	t.Run("record<table>, TypeBytes base64, FindOneFetch, Upsert, and REFERENCE ON DELETE CASCADE", func(t *testing.T) {
		_, err := ad.Create(ctx, schema.ModelUsers, map[string]any{
			"id":             "usr_int_1",
			"email":          "alice@example.com",
			"email_verified": true,
			"created_at":     now,
			"updated_at":     now,
		})
		if err != nil {
			t.Fatalf("Create user: %v", err)
		}

		rawBytes := []byte{0xde, 0xad, 0xbe, 0xef}
		pkRow, err := ad.Upsert(ctx, "passkeys", map[string]any{
			"id":         "pk_int_1",
			"user_id":    "usr_int_1",
			"public_key": base64.StdEncoding.EncodeToString(rawBytes),
			"created_at": now,
		})
		if err != nil {
			t.Fatalf("Upsert passkey: %v", err)
		}
		if pkRow["user_id"] != "usr_int_1" {
			t.Errorf("expected unwrapped user_id usr_int_1, got %#v", pkRow["user_id"])
		}
		if gotBytes, ok := pkRow["public_key"].([]byte); !ok || !bytes.Equal(gotBytes, rawBytes) {
			t.Errorf("public_key = %#v, want %v", pkRow["public_key"], rawBytes)
		}

		fetched, err := ad.FindOneFetch(ctx, "passkeys", []adapter.Condition{
			adapter.Eq("id", "pk_int_1"),
		}, "user_id")
		if err != nil {
			t.Fatalf("FindOneFetch: %v", err)
		}
		nestedUser, ok := fetched["user_id"].(map[string]any)
		if !ok || nestedUser["email"] != "alice@example.com" {
			t.Errorf("expected fetched user map with email alice@example.com, got %#v", fetched["user_id"])
		}

		// Delete parent user and verify SurrealDB 3.0 REFERENCE ON DELETE CASCADE removes child passkey
		if _, err := ad.Delete(ctx, schema.ModelUsers, []adapter.Condition{adapter.Eq("id", "usr_int_1")}); err != nil {
			t.Fatalf("Delete user: %v", err)
		}
		_, err = ad.FindOne(ctx, "passkeys", []adapter.Condition{adapter.Eq("id", "pk_int_1")})
		if !errors.Is(err, adapter.ErrNotFound) {
			t.Errorf("expected child passkey cascaded on parent delete (ErrNotFound), got %v", err)
		}
	})

	t.Run("bridge.New(ad).Transaction rolls back on error", func(t *testing.T) {
		st := bridge.New(ad)
		rollbackErr := errors.New("abort transaction")

		err := st.Transaction(ctx, func(txCtx context.Context) error {
			if err := st.Users().Create(txCtx, &user.User{
				ID:        "usr_rollback",
				Email:     "rollback@example.com",
				CreatedAt: now,
				UpdatedAt: now,
			}); err != nil {
				return err
			}
			return rollbackErr
		})
		if !errors.Is(err, rollbackErr) {
			t.Fatalf("Transaction err = %v, want %v", err, rollbackErr)
		}

		_, err = st.Users().GetByID(ctx, "usr_rollback")
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("expected rolled-back user not to exist (store.ErrNotFound), got %v", err)
		}
	})

	t.Run("IndexFullText BM25 Search, DialectDDL DEFINE EVENT, and transactional QueryRaw", func(t *testing.T) {
		_, err := ad.Create(ctx, "articles", map[string]any{
			"id":        "art_1",
			"title":     "SurrealDB Fulltext Search",
			"body":      "BM25 ranking with custom analyzers in GoModularAuth",
			"published": true,
		})
		if err != nil {
			t.Fatalf("Create art_1: %v", err)
		}
		_, err = ad.Create(ctx, "articles", map[string]any{
			"id":        "art_2",
			"title":     "Draft Note",
			"body":      "Unpublished BM25 fulltext notes",
			"published": false,
		})
		if err != nil {
			t.Fatalf("Create art_2: %v", err)
		}

		// Verify DialectDDL DEFINE EVENT fired and populated audit_logs.
		auditCount, err := ad.Count(ctx, "audit_logs", []adapter.Condition{adapter.Eq("action", "created")})
		if err != nil {
			t.Fatalf("Count audit_logs: %v", err)
		}
		if auditCount < 2 {
			t.Errorf("expected at least 2 audit_logs created by DEFINE EVENT, got %d", auditCount)
		}

		// Verify BM25 Search filters by Where and strips __gma_score.
		matches, err := ad.Search(ctx, adapter.SearchQuery{
			Model:  "articles",
			Query:  "fulltext BM25",
			Fields: []string{"title", "body"},
			Where:  []adapter.Condition{adapter.Eq("published", true)},
			Limit:  5,
		})
		if err != nil {
			t.Fatalf("Search articles: %v", err)
		}
		if len(matches) != 1 || matches[0]["id"] != "art_1" {
			t.Fatalf("unexpected Search matches: %+v", matches)
		}
		if _, hasScore := matches[0]["__gma_score"]; hasScore {
			t.Errorf("expected internal __gma_score stripped from Search result: %+v", matches[0])
		}

		// Verify QueryRaw standalone.
		rawRows, err := ad.QueryRaw(ctx, "SELECT * FROM articles WHERE published = $pub;", map[string]any{"pub": true})
		if err != nil {
			t.Fatalf("QueryRaw standalone: %v", err)
		}
		if len(rawRows) != 1 || rawRows[0]["id"] != "art_1" {
			t.Errorf("unexpected QueryRaw rows: %+v", rawRows)
		}

		// Verify transactional QueryRaw rollback.
		txErr := errors.New("rollback raw insert")
		err = ad.Transaction(ctx, func(txCtx context.Context, tx adapter.Adapter) error {
			rawExec, ok := tx.(adapter.RawExecutor)
			if !ok {
				t.Fatal("expected transactional adapter to implement adapter.RawExecutor")
			}
			_, qErr := rawExec.QueryRaw(
				txCtx,
				"CREATE articles:art_tx SET title = $title, body = $body, published = true;",
				map[string]any{"title": "Tx Article", "body": "Will roll back"},
			)
			if qErr != nil {
				return qErr
			}
			return txErr
		})
		if !errors.Is(err, txErr) {
			t.Fatalf("Transaction with QueryRaw err = %v, want %v", err, txErr)
		}

		_, err = ad.FindOne(ctx, "articles", []adapter.Condition{adapter.Eq("id", "art_tx")})
		if !errors.Is(err, adapter.ErrNotFound) {
			t.Errorf("expected rolled-back QueryRaw article not to exist (ErrNotFound), got %v", err)
		}
	})
}
