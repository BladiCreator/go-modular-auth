package adapter_test

import (
	"context"
	"testing"

	"github.com/BladiCreator/go-modular-auth/adapter"
	adaptermem "github.com/BladiCreator/go-modular-auth/adapter/memory"
	"github.com/BladiCreator/go-modular-auth/schema"
)

type stubCapabilities struct {
	engine string
	rows   []map[string]any
}

var (
	_ adapter.Searcher    = (*stubCapabilities)(nil)
	_ adapter.RawExecutor = (*stubCapabilities)(nil)
)

func (s *stubCapabilities) Search(_ context.Context, q adapter.SearchQuery) ([]map[string]any, error) {
	return []map[string]any{
		{
			"model":  q.Model,
			"query":  q.Query,
			"fields": q.Fields,
			"limit":  q.Limit,
			"offset": q.Offset,
		},
	}, nil
}

func (s *stubCapabilities) Engine() string {
	return s.engine
}

func (s *stubCapabilities) QueryRaw(_ context.Context, _ string, _ map[string]any) ([]map[string]any, error) {
	return s.rows, nil
}

func TestConditions(t *testing.T) {
	c1 := adapter.Eq("email", "test@example.com")
	if c1.Field != "email" || c1.Operator != adapter.OpEq || c1.Value != "test@example.com" {
		t.Errorf("unexpected Eq condition: %+v", c1)
	}

	c2 := adapter.Ne("status", "revoked")
	if c2.Operator != adapter.OpNe {
		t.Errorf("unexpected Ne operator: %v", c2.Operator)
	}

	c3 := adapter.In("role", "admin", "owner")
	if c3.Operator != adapter.OpIn {
		t.Errorf("unexpected In operator: %v", c3.Operator)
	}

	c4 := adapter.IsNull("used_at")
	if c4.Operator != adapter.OpIsNull || c4.Value != nil {
		t.Errorf("unexpected IsNull condition: %+v", c4)
	}

	c5 := adapter.IsNotNull("used_at")
	if c5.Operator != adapter.OpIsNotNull {
		t.Errorf("unexpected IsNotNull condition: %+v", c5)
	}
}

func TestOptionalCapabilities(t *testing.T) {
	t.Parallel()

	t.Run("Searcher and RawExecutor optional capability contracts", func(t *testing.T) {
		t.Parallel()

		stub := &stubCapabilities{
			engine: schema.DialectPostgres,
			rows:   []map[string]any{{"ok": true}},
		}

		var searcher adapter.Searcher = stub
		gotSearch, err := searcher.Search(t.Context(), adapter.SearchQuery{
			Model:  "articles",
			Query:  "modular auth",
			Fields: []string{"title", "body"},
			Where:  []adapter.Condition{adapter.Eq("published", true)},
			Limit:  10,
			Offset: 2,
		})
		if err != nil {
			t.Fatalf("Search() unexpected error: %v", err)
		}
		if len(gotSearch) != 1 || gotSearch[0]["model"] != "articles" || gotSearch[0]["query"] != "modular auth" {
			t.Errorf("unexpected Search() result: %+v", gotSearch)
		}

		var rawExec adapter.RawExecutor = stub
		if rawExec.Engine() != schema.DialectPostgres {
			t.Errorf("Engine() = %q, want %q", rawExec.Engine(), schema.DialectPostgres)
		}
		gotRaw, err := rawExec.QueryRaw(t.Context(), "SELECT 1", map[string]any{"x": 1})
		if err != nil {
			t.Fatalf("QueryRaw() unexpected error: %v", err)
		}
		if len(gotRaw) != 1 || gotRaw[0]["ok"] != true {
			t.Errorf("unexpected QueryRaw() result: %+v", gotRaw)
		}
	})

	t.Run("memory adapter does not implement RawExecutor", func(t *testing.T) {
		t.Parallel()

		var mem adapter.Adapter = adaptermem.New()
		if _, ok := any(mem).(adapter.RawExecutor); ok {
			t.Fatal("expected adapter/memory not to implement adapter.RawExecutor")
		}
	})
}
