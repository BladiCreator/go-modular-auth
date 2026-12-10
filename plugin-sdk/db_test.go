package sdk_test

import (
	"context"
	"errors"
	"testing"
	"time"

	auth "github.com/BladiCreator/go-modular-auth"
	"github.com/BladiCreator/go-modular-auth/adapter"
	adaptermem "github.com/BladiCreator/go-modular-auth/adapter/memory"
	sdk "github.com/BladiCreator/go-modular-auth/plugin-sdk"
	"github.com/BladiCreator/go-modular-auth/schema"
)

type DummyRecord struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	Secret    string    `json:"secret"`
	CreatedAt time.Time `json:"created_at"`
}

type dummyPlugin struct {
	repo *sdk.Repository[DummyRecord]
}

func (p *dummyPlugin) ID() string { return "dummy" }

func (p *dummyPlugin) RegisterSchema(s *schema.Schema) error {
	m := schema.NewModel("dummies", "dummies", "id")
	_ = m.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
	_ = m.AddField(schema.Field{Name: "user_id", Type: schema.TypeString, Required: true})
	_ = m.AddField(schema.Field{Name: "secret", Type: schema.TypeString, Required: true})
	_ = m.AddField(schema.Field{Name: "created_at", Type: schema.TypeTime, Required: true})
	return s.AddModel(m)
}

func (p *dummyPlugin) Init(h *auth.Host) error {
	ctx := sdk.NewContext(h)
	p.repo = sdk.Model[DummyRecord](ctx, "dummies")
	return nil
}

func TestSDK_GenericRepository(t *testing.T) {
	ctx := context.Background()
	memAdapter := adaptermem.New()
	dp := &dummyPlugin{}

	_, err := auth.New(auth.Config{
		Adapter: memAdapter,
		Plugins: []auth.PluginModule{dp},
	})
	if err != nil {
		t.Fatalf("auth.New failed: %v", err)
	}

	if dp.repo == nil {
		t.Fatal("expected repo to be initialized")
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	rec := &DummyRecord{
		ID:        "rec_1",
		UserID:    "usr_1",
		Secret:    "super_secret",
		CreatedAt: now,
	}

	// 1. Create
	if err := dp.repo.Create(ctx, rec); err != nil {
		t.Fatalf("repo.Create failed: %v", err)
	}

	// 2. FindOne
	found, err := dp.repo.FindOne(ctx, adapter.Eq("id", "rec_1"))
	if err != nil {
		t.Fatalf("repo.FindOne failed: %v", err)
	}
	if found.Secret != "super_secret" {
		t.Errorf("expected super_secret, got %v", found.Secret)
	}

	// 3. FindMany
	all, err := dp.repo.FindMany(ctx, adapter.Query{
		Where: []adapter.Condition{adapter.Eq("user_id", "usr_1")},
	})
	if err != nil {
		t.Fatalf("repo.FindMany failed: %v", err)
	}
	if len(all) != 1 {
		t.Errorf("expected 1 record, got %d", len(all))
	}

	// 4. Count
	count, err := dp.repo.Count(ctx, adapter.Eq("user_id", "usr_1"))
	if err != nil {
		t.Fatalf("repo.Count failed: %v", err)
	}
	if count != 1 {
		t.Errorf("expected count 1, got %d", count)
	}

	// 5. Delete
	deleted, err := dp.repo.Delete(ctx, adapter.Eq("id", "rec_1"))
	if err != nil {
		t.Fatalf("repo.Delete failed: %v", err)
	}
	if deleted != 1 {
		t.Errorf("expected 1 deleted, got %d", deleted)
	}
}

type mockSearcherAdapter struct {
	adapter.Adapter
	searchCalled bool
	lastQuery    adapter.SearchQuery
	searchRows   []map[string]any
	searchErr    error
}

var _ adapter.Searcher = (*mockSearcherAdapter)(nil)

func (m *mockSearcherAdapter) Search(_ context.Context, q adapter.SearchQuery) ([]map[string]any, error) {
	m.searchCalled = true
	m.lastQuery = q
	return m.searchRows, m.searchErr
}

type ArticleRecord struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Body      string `json:"body"`
	Published bool   `json:"published"`
}

func TestRepository_Search(t *testing.T) {
	t.Parallel()

	t.Run("returns ErrAdapterNotConfigured when adapter is nil", func(t *testing.T) {
		t.Parallel()
		repo := sdk.FromAdapter[ArticleRecord](nil, "articles")
		_, err := repo.Search(t.Context(), adapter.SearchQuery{
			Query:  "auth",
			Fields: []string{"title"},
		})
		if !errors.Is(err, sdk.ErrAdapterNotConfigured) {
			t.Errorf("Search() error = %v, want ErrAdapterNotConfigured", err)
		}
	})

	t.Run("rejects empty or whitespace-only Fields", func(t *testing.T) {
		t.Parallel()
		repo := sdk.FromAdapter[ArticleRecord](adaptermem.New(), "articles")
		if _, err := repo.Search(t.Context(), adapter.SearchQuery{Query: "auth"}); err == nil {
			t.Fatal("expected error when SearchQuery.Fields is empty")
		}
		if _, err := repo.Search(t.Context(), adapter.SearchQuery{Query: "   ", Fields: []string{"  ", "\t"}}); err == nil {
			t.Fatal("expected error when SearchQuery.Fields contains only whitespace")
		}
	})

	t.Run("delegates to native adapter.Searcher when implemented and normalizes fields", func(t *testing.T) {
		t.Parallel()

		mock := &mockSearcherAdapter{
			Adapter: adaptermem.New(),
			searchRows: []map[string]any{
				{"id": "art_1", "title": "Go Modular Auth", "body": "BM25 native path", "published": true},
			},
		}
		repo := sdk.FromAdapter[ArticleRecord](mock, "articles")

		got, err := repo.Search(t.Context(), adapter.SearchQuery{
			Query:  "modular",
			Fields: []string{" title ", "body", "title", "   "},
			Where:  []adapter.Condition{adapter.Eq("published", true)},
			Limit:  5,
			Offset: 1,
		})
		if err != nil {
			t.Fatalf("Search() unexpected error: %v", err)
		}
		if !mock.searchCalled {
			t.Fatal("expected native Searcher.Search to be invoked")
		}
		if mock.lastQuery.Model != "articles" {
			t.Errorf("SearchQuery.Model = %q, want %q", mock.lastQuery.Model, "articles")
		}
		if len(mock.lastQuery.Fields) != 2 || mock.lastQuery.Fields[0] != "title" || mock.lastQuery.Fields[1] != "body" {
			t.Errorf("SearchQuery.Fields = %v, want [title body]", mock.lastQuery.Fields)
		}
		if len(got) != 1 || got[0].ID != "art_1" || got[0].Title != "Go Modular Auth" {
			t.Errorf("unexpected decoded Search result: %+v", got)
		}
	})

	t.Run("falls back transparently over adapter/memory with multi-token matching, Where, Offset, and Limit", func(t *testing.T) {
		t.Parallel()

		ctx := t.Context()
		mem := adaptermem.New()
		s := schema.New()
		m := schema.NewModel("articles", "articles", "id")
		_ = m.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
		_ = m.AddField(schema.Field{Name: "title", Type: schema.TypeString, Required: true})
		_ = m.AddField(schema.Field{Name: "body", Type: schema.TypeString, Required: true})
		_ = m.AddField(schema.Field{Name: "published", Type: schema.TypeBool, Required: true})
		_ = s.AddModel(m)
		if err := mem.RegisterSchema(ctx, s); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		repo := sdk.FromAdapter[ArticleRecord](mem, "articles")
		seed := []ArticleRecord{
			{ID: "a1", Title: "Modular Auth Guide", Body: "Fulltext search across SQL and SurrealDB", Published: true},
			{ID: "a2", Title: "Modular Auth Draft", Body: "Fulltext search notes", Published: false},
			{ID: "a3", Title: "Search Architecture", Body: "Modular indexing and auth capabilities", Published: true},
			{ID: "a4", Title: "Unrelated Topic", Body: "Nothing to see here", Published: true},
		}
		for i := range seed {
			if err := repo.Create(ctx, &seed[i]); err != nil {
				t.Fatalf("Create seed[%d]: %v", i, err)
			}
		}

		// Multi-token case-insensitive match across title & body + Where filter.
		matches, err := repo.Search(ctx, adapter.SearchQuery{
			Query:  "  MODULAR   search ",
			Fields: []string{"title", "body"},
			Where:  []adapter.Condition{adapter.Eq("published", true)},
		})
		if err != nil {
			t.Fatalf("Search fallback failed: %v", err)
		}
		if len(matches) != 2 {
			t.Fatalf("expected 2 published matches for 'MODULAR search', got %d: %+v", len(matches), matches)
		}

		// Offset and Limit pagination.
		paged, err := repo.Search(ctx, adapter.SearchQuery{
			Query:  "modular search",
			Fields: []string{"title", "body"},
			Where:  []adapter.Condition{adapter.Eq("published", true)},
			Offset: 1,
			Limit:  1,
		})
		if err != nil {
			t.Fatalf("Search fallback paged failed: %v", err)
		}
		if len(paged) != 1 {
			t.Fatalf("expected 1 paged result, got %d: %+v", len(paged), paged)
		}

		// Offset past end returns empty non-nil slice.
		pastEnd, err := repo.Search(ctx, adapter.SearchQuery{
			Query:  "modular search",
			Fields: []string{"title", "body"},
			Where:  []adapter.Condition{adapter.Eq("published", true)},
			Offset: 10,
		})
		if err != nil {
			t.Fatalf("Search fallback pastEnd failed: %v", err)
		}
		if pastEnd == nil || len(pastEnd) != 0 {
			t.Errorf("expected non-nil empty slice for Offset past end, got %#v", pastEnd)
		}

		// Blank query returns all rows matching Where.
		allPublished, err := repo.Search(ctx, adapter.SearchQuery{
			Query:  "   ",
			Fields: []string{"title"},
			Where:  []adapter.Condition{adapter.Eq("published", true)},
		})
		if err != nil {
			t.Fatalf("Search fallback blank query failed: %v", err)
		}
		if len(allPublished) != 3 {
			t.Errorf("expected 3 published articles on blank query, got %d", len(allPublished))
		}
	})
}
