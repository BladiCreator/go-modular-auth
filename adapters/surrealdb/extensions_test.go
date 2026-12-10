package surrealdb_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/BladiCreator/go-modular-auth/adapter"
	"github.com/BladiCreator/go-modular-auth/adapters/surrealdb"
	"github.com/BladiCreator/go-modular-auth/schema"
	"github.com/surrealdb/surrealdb.go/pkg/models"
)

func TestAdapter_Upsert(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 20, 20, 0, 0, 0, time.UTC)

	t.Run("Upsert with custom PK invokes surreal.Upsert on RecordID and normalizes result", func(t *testing.T) {
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			if call.Method != "upsert" {
				t.Fatalf("expected RPC method 'upsert', got %q", call.Method)
			}
			return map[string]any{
				"id":           models.NewRecordID("auth_oauth_states", "st_upsert_1"),
				"provider":     "github",
				"redirect_uri": "https://app.example.com/oauth",
			}, nil
		})

		ad := surrealdb.New(db)
		if err := ad.RegisterSchema(ctx, newCustomPKSchema(t)); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		got, err := ad.Upsert(ctx, "oauth_states", map[string]any{
			"state":       "st_upsert_1",
			"provider":    "github",
			"redirectURI": "https://app.example.com/oauth",
		})
		if err != nil {
			t.Fatalf("Upsert: %v", err)
		}

		calls := mc.recordedCalls()
		if len(calls) != 1 || calls[0].Method != "upsert" {
			t.Fatalf("expected 1 upsert call, got %+v", calls)
		}
		if !reflect.DeepEqual(calls[0].Params[0], models.NewRecordID("auth_oauth_states", "st_upsert_1")) {
			t.Errorf("Upsert target = %#v, want RecordID auth_oauth_states:st_upsert_1", calls[0].Params[0])
		}
		payload := calls[0].Params[1].(map[string]any)
		if _, hasState := payload["state"]; hasState {
			t.Errorf("expected custom PK 'state' excluded from Upsert payload: %+v", payload)
		}
		if payload["redirect_uri"] != "https://app.example.com/oauth" {
			t.Errorf("expected mapped DBName 'redirect_uri' in payload, got %+v", payload)
		}

		if got["state"] != "st_upsert_1" || got["redirectURI"] != "https://app.example.com/oauth" {
			t.Errorf("unexpected normalized Upsert result: %+v", got)
		}
	})

	t.Run("Upsert coerces Reference RecordID and propagates context transaction", func(t *testing.T) {
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			switch call.Method {
			case "begin":
				return models.UUID{}, nil
			case "commit":
				return nil, nil
			case "upsert":
				return map[string]any{
					"id":         models.NewRecordID("app_passkeys", "pk_up_1"),
					"user_id":    models.NewRecordID("app_users", "usr_7"),
					"org_id":     models.None,
					"public_key": []byte{1, 2, 3},
					"created_at": models.CustomDateTime{Time: now},
				}, nil
			default:
				return nil, nil
			}
		})

		ad := surrealdb.New(db)
		if err := ad.RegisterSchema(ctx, newRichSurreal3Schema(t)); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		err := ad.Transaction(ctx, func(txCtx context.Context, _ adapter.Adapter) error {
			// Call Upsert on outer ad using txCtx to verify context transaction propagation
			got, err := ad.Upsert(txCtx, "passkeys", map[string]any{
				"id":         "pk_up_1",
				"user_id":    "usr_7",
				"org_id":     "",
				"public_key": "AQID",
				"created_at": now,
			})
			if err != nil {
				return err
			}
			if got["user_id"] != "usr_7" || got["org_id"] != nil {
				t.Errorf("unexpected normalized Upsert row: %+v", got)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("Transaction with Upsert: %v", err)
		}

		var sawUpsertWithTxn bool
		for _, c := range mc.recordedCalls() {
			if c.Method == "upsert" && c.Txn != nil {
				sawUpsertWithTxn = true
			}
		}
		if !sawUpsertWithTxn {
			t.Errorf("expected upsert call inside Transaction to carry non-nil Txn")
		}
	})
}

func TestAdapter_FindFetch(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 20, 21, 0, 0, 0, time.UTC)
	s := newRichSurreal3Schema(t)

	t.Run("FindManyFetch appends FETCH with resolved DB columns and recursively normalizes nested records", func(t *testing.T) {
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			return mockQueryOK([]map[string]any{
				{
					"id": models.NewRecordID("app_passkeys", "pk_fetch_1"),
					"user_id": map[string]any{
						"id":          models.NewRecordID("app_users", "usr_99"),
						"role":        "admin",
						"active":      true,
						"login_count": int64(5),
					},
					"org_id":     models.None,
					"created_at": models.CustomDateTime{Time: now},
				},
			}), nil
		})

		ad := surrealdb.New(db)
		if err := ad.RegisterSchema(ctx, s); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		rows, err := ad.FindManyFetch(ctx, adapter.Query{
			Model:  "passkeys",
			Where:  []adapter.Condition{adapter.Eq("aaguid", "0000-1111")},
			SortBy: "created_at",
			Desc:   true,
			Limit:  10,
		}, "user_id", "org_id")
		if err != nil {
			t.Fatalf("FindManyFetch: %v", err)
		}

		call := mc.recordedCalls()[0]
		gotSQL, _ := call.Params[0].(string)
		wantSQL := "SELECT * FROM app_passkeys WHERE `aaguid` = $p_0 ORDER BY `created_at` DESC LIMIT 10 FETCH `user_id`, `org_id`"
		if gotSQL != wantSQL {
			t.Errorf("FindManyFetch SQL = %q, want %q", gotSQL, wantSQL)
		}

		if len(rows) != 1 {
			t.Fatalf("expected 1 row, got %d", len(rows))
		}
		nestedUser, ok := rows[0]["user_id"].(map[string]any)
		if !ok {
			t.Fatalf("expected fetched user_id to be normalized map[string]any, got %T (%#v)", rows[0]["user_id"], rows[0]["user_id"])
		}
		if nestedUser["id"] != "usr_99" || nestedUser["role"] != "admin" {
			t.Errorf("unexpected nested fetched user: %+v", nestedUser)
		}
		if rows[0]["org_id"] != nil {
			t.Errorf("expected NONE org_id to normalize to nil, got %#v", rows[0]["org_id"])
		}
	})

	t.Run("FindOneFetch uses direct RecordID target on single-PK equality and returns ErrNotFound when empty", func(t *testing.T) {
		var callCount int
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			callCount++
			if callCount == 1 {
				return mockQueryOK([]map[string]any{
					{
						"id": models.NewRecordID("app_passkeys", "pk_fetch_1"),
						"user_id": map[string]any{
							"id":   models.NewRecordID("app_users", "usr_99"),
							"role": "member",
						},
						"created_at": models.CustomDateTime{Time: now},
					},
				}), nil
			}
			return mockQueryOK([]map[string]any{}), nil
		})

		ad := surrealdb.New(db)
		if err := ad.RegisterSchema(ctx, s); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		row, err := ad.FindOneFetch(ctx, "passkeys", []adapter.Condition{
			adapter.Eq("id", "pk_fetch_1"),
		}, "user_id")
		if err != nil {
			t.Fatalf("FindOneFetch: %v", err)
		}

		call0 := mc.recordedCalls()[0]
		sql0, _ := call0.Params[0].(string)
		vars0, _ := call0.Params[1].(map[string]any)
		wantSQL := "SELECT * FROM $target_id FETCH `user_id`;"
		if sql0 != wantSQL {
			t.Errorf("FindOneFetch single-PK SQL = %q, want %q", sql0, wantSQL)
		}
		if !reflect.DeepEqual(vars0["target_id"], models.NewRecordID("app_passkeys", "pk_fetch_1")) {
			t.Errorf("target_id = %#v, want app_passkeys:pk_fetch_1", vars0["target_id"])
		}
		nestedUser, ok := row["user_id"].(map[string]any)
		if !ok || nestedUser["id"] != "usr_99" {
			t.Errorf("unexpected FindOneFetch nested user: %#v", row["user_id"])
		}

		_, err = ad.FindOneFetch(ctx, "passkeys", []adapter.Condition{
			adapter.Eq("id", "pk_missing"),
		}, "user_id")
		if !errors.Is(err, adapter.ErrNotFound) {
			t.Errorf("FindOneFetch missing err = %v, want ErrNotFound", err)
		}
	})

	t.Run("Whitespace-only fetchFields omit FETCH and slice references normalize cleanly", func(t *testing.T) {
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			if call.Method == "select" {
				return map[string]any{
					"id": models.NewRecordID("app_passkeys", "pk_ws_1"),
					"user_id": []any{
						map[string]any{"id": models.NewRecordID("app_users", "usr_a"), "role": "admin"},
						models.NewRecordID("app_users", "usr_b"),
					},
					"created_at": models.CustomDateTime{Time: now},
				}, nil
			}
			return mockQueryOK([]map[string]any{}), nil
		})

		ad := surrealdb.New(db)
		_ = ad.RegisterSchema(ctx, s)

		// FindOneFetch with whitespace-only fetchFields delegates to FindOne (direct select!)
		row, err := ad.FindOneFetch(ctx, "passkeys", []adapter.Condition{
			adapter.Eq("id", "pk_ws_1"),
		}, "   ", "")
		if err != nil {
			t.Fatalf("FindOneFetch whitespace: %v", err)
		}

		// FindManyFetch with whitespace-only fetchFields omits trailing FETCH
		_, err = ad.FindManyFetch(ctx, adapter.Query{Model: "passkeys"}, "  ", "\t")
		if err != nil {
			t.Fatalf("FindManyFetch whitespace: %v", err)
		}

		calls := mc.recordedCalls()
		if calls[0].Method != "select" {
			t.Errorf("expected FindOneFetch with blank fetchFields to delegate to 'select', got %q", calls[0].Method)
		}
		manySQL, _ := calls[1].Params[0].(string)
		if manySQL != "SELECT * FROM app_passkeys" {
			t.Errorf("expected no trailing FETCH on blank fetchFields, got %q", manySQL)
		}

		sliceVal, ok := row["user_id"].([]any)
		if !ok || len(sliceVal) != 2 {
			t.Fatalf("expected normalized []any of len 2 for slice reference, got %#v", row["user_id"])
		}
		firstElem, ok := sliceVal[0].(map[string]any)
		if !ok || firstElem["id"] != "usr_a" {
			t.Errorf("expected normalized nested map at [0], got %#v", sliceVal[0])
		}
		if sliceVal[1] != "usr_b" {
			t.Errorf("expected unwrapped ID 'usr_b' at [1], got %#v", sliceVal[1])
		}
	})
}

func TestAdapter_Search(t *testing.T) {
	ctx := t.Context()

	newArticleSchema := func(t *testing.T) *schema.Schema {
		t.Helper()
		s := schema.New()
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
		if err := s.AddModel(m); err != nil {
			t.Fatalf("AddModel articles: %v", err)
		}
		return s
	}

	t.Run("rejects empty or whitespace-only Fields even when Query is blank", func(t *testing.T) {
		ad := surrealdb.New(nil)
		if _, err := ad.Search(ctx, adapter.SearchQuery{Model: "articles", Query: "auth"}); err == nil {
			t.Fatal("expected error when Fields is empty")
		}
		if _, err := ad.Search(ctx, adapter.SearchQuery{Model: "articles", Query: "   ", Fields: []string{"  ", "\t"}}); err == nil {
			t.Fatal("expected error when Fields contains only whitespace")
		}
	})

	t.Run("blank query delegates to FindMany", func(t *testing.T) {
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			return mockQueryOK([]map[string]any{
				{
					"id":            models.NewRecordID("app_articles", "art_1"),
					"article_title": "Intro",
				},
			}), nil
		})
		ad := surrealdb.New(db)
		_ = ad.RegisterSchema(ctx, newArticleSchema(t))

		rows, err := ad.Search(ctx, adapter.SearchQuery{
			Model:  "articles",
			Query:  "   ",
			Fields: []string{"title"},
			Where:  []adapter.Condition{adapter.Eq("published", true)},
			Limit:  5,
			Offset: 2,
		})
		if err != nil {
			t.Fatalf("Search blank query failed: %v", err)
		}
		if len(rows) != 1 || rows[0]["title"] != "Intro" {
			t.Fatalf("unexpected rows: %+v", rows)
		}
		gotSQL, _ := mc.recordedCalls()[0].Params[0].(string)
		wantSQL := "SELECT * FROM app_articles WHERE `published` = $p_0 LIMIT 5 START 2"
		if gotSQL != wantSQL {
			t.Errorf("delegated SQL = %q, want %q", gotSQL, wantSQL)
		}
	})

	t.Run("uses BM25 query and strips __gma_score when all fields are covered by IndexFullText", func(t *testing.T) {
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			return mockQueryOK([]map[string]any{
				{
					"id":            models.NewRecordID("app_articles", "art_1"),
					"article_title": "Modular Auth Guide",
					"body":          "Full-text BM25 search",
					"__gma_score":   4.25,
				},
			}), nil
		})
		ad := surrealdb.New(db)
		_ = ad.RegisterSchema(ctx, newArticleSchema(t))

		rows, err := ad.Search(ctx, adapter.SearchQuery{
			Model:  "articles",
			Query:  "modular auth",
			Fields: []string{"title", "body", "title"},
			Where:  []adapter.Condition{adapter.Eq("published", true)},
			Limit:  10,
			Offset: 1,
		})
		if err != nil {
			t.Fatalf("Search BM25 failed: %v", err)
		}

		call := mc.recordedCalls()[0]
		gotSQL, _ := call.Params[0].(string)
		gotVars, _ := call.Params[1].(map[string]any)
		wantSQL := "SELECT *, ((search::score(0) ?? 0) + (search::score(1) ?? 0)) AS __gma_score FROM app_articles WHERE (`article_title` @0@ $search_q OR `body` @1@ $search_q) AND `published` = $p_0 ORDER BY __gma_score DESC LIMIT 10 START 1"
		if gotSQL != wantSQL {
			t.Errorf("BM25 SQL =\n  %s\nwant:\n  %s", gotSQL, wantSQL)
		}
		if gotVars["search_q"] != "modular auth" || gotVars["p_0"] != true {
			t.Errorf("unexpected BM25 vars: %+v", gotVars)
		}

		if len(rows) != 1 {
			t.Fatalf("expected 1 row, got %d", len(rows))
		}
		if _, hasScore := rows[0]["__gma_score"]; hasScore {
			t.Errorf("expected internal __gma_score to be stripped, got %+v", rows[0])
		}
		if rows[0]["id"] != "art_1" || rows[0]["title"] != "Modular Auth Guide" {
			t.Errorf("unexpected normalized row: %+v", rows[0])
		}
	})

	t.Run("falls back to null-safe lowercase string::contains when any field lacks IndexFullText", func(t *testing.T) {
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			return mockQueryOK([]map[string]any{}), nil
		})
		ad := surrealdb.New(db)
		_ = ad.RegisterSchema(ctx, newArticleSchema(t))

		rows, err := ad.Search(ctx, adapter.SearchQuery{
			Model:  "articles",
			Query:  "guide",
			Fields: []string{"title", "summary"},
			Where:  []adapter.Condition{adapter.Eq("published", true)},
			Limit:  5,
			Offset: 2,
		})
		if err != nil {
			t.Fatalf("Search fallback failed: %v", err)
		}
		if rows == nil || len(rows) != 0 {
			t.Fatalf("expected non-nil empty slice, got %#v", rows)
		}

		call := mc.recordedCalls()[0]
		gotSQL, _ := call.Params[0].(string)
		wantSQL := "SELECT * FROM app_articles WHERE ((`article_title` != NULL AND `article_title` != NONE AND string::contains(string::lowercase(`article_title`), string::lowercase($search_q))) OR (`summary` != NULL AND `summary` != NONE AND string::contains(string::lowercase(`summary`), string::lowercase($search_q)))) AND `published` = $p_0 LIMIT 5 START 2"
		if gotSQL != wantSQL {
			t.Errorf("fallback SQL =\n  %s\nwant:\n  %s", gotSQL, wantSQL)
		}
	})

	t.Run("PK included in IndexFullText is excluded from BM25 fullTextCols", func(t *testing.T) {
		s := schema.New()
		m := schema.NewModel("articles", "app_articles", "id")
		_ = m.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
		_ = m.AddField(schema.Field{Name: "title", Type: schema.TypeString, Required: true})
		m.Indexes = append(m.Indexes, schema.Index{
			Name:   "ft_pk_title",
			Fields: []string{"id", "title"},
			Kind:   schema.IndexFullText,
		})
		_ = s.AddModel(m)

		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			return mockQueryOK([]map[string]any{}), nil
		})
		ad := surrealdb.New(db)
		_ = ad.RegisterSchema(ctx, s)

		_, err := ad.Search(ctx, adapter.SearchQuery{
			Model:  "articles",
			Query:  "hello",
			Fields: []string{"id", "title"},
		})
		if err != nil {
			t.Fatalf("Search failed: %v", err)
		}
		gotSQL, _ := mc.recordedCalls()[0].Params[0].(string)
		if reflect.DeepEqual(gotSQL, "") || strings.Contains(gotSQL, "@0@") {
			t.Errorf("expected fallback query (not BM25) when PK field is searched, got: %s", gotSQL)
		}
	})
}

func TestAdapter_RawExecutor(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)

	t.Run("Engine returns canonical surrealdb dialect", func(t *testing.T) {
		ad := surrealdb.New(nil)
		if got := ad.Engine(); got != schema.DialectSurrealDB {
			t.Errorf("Engine() = %q, want %q", got, schema.DialectSurrealDB)
		}
	})

	t.Run("QueryRaw rejects blank query", func(t *testing.T) {
		ad := surrealdb.New(nil)
		if _, err := ad.QueryRaw(ctx, "   ", nil); err == nil {
			t.Fatal("expected error for blank QueryRaw")
		}
	})

	t.Run("QueryRaw normalizes multi-statement last non-nil result, single map, scalar, and errors", func(t *testing.T) {
		var step int
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			step++
			switch step {
			case 1:
				// Multi-statement: LET returns NONE/nil, SELECT returns rows.
				return []map[string]any{
					{"status": "OK", "time": "1µs", "result": nil},
					{
						"status": "OK",
						"time":   "5µs",
						"result": []any{
							map[string]any{
								"id":         models.NewRecordID("users", "u1"),
								"created_at": models.CustomDateTime{Time: now},
							},
						},
					},
				}, nil
			case 2:
				// Single map object result.
				return mockQueryOK(map[string]any{"total": int64(7)}), nil
			case 3:
				// Scalar result.
				return mockQueryOK(int64(42)), nil
			case 4:
				// Statement error maps through MapError.
				return []map[string]any{
					{"status": "OK", "time": "1µs", "result": nil},
					{"status": "ERR", "time": "1µs", "result": "Database record `users:u1` already exists"},
				}, nil
			case 5:
				// Multi-statement where earlier statement returned rows but final statement returned NONE/nil.
				return []map[string]any{
					{"status": "OK", "time": "1µs", "result": []any{map[string]any{"id": models.NewRecordID("articles", "a1")}}},
					{"status": "OK", "time": "1µs", "result": nil},
				}, nil
			default:
				return mockQueryOK([]any{}), nil
			}
		})

		ad := surrealdb.New(db)

		rows, err := ad.QueryRaw(ctx, "LET $x = $min; SELECT * FROM users WHERE age > $x;", map[string]any{"min": 18})
		if err != nil {
			t.Fatalf("QueryRaw multi-stmt failed: %v", err)
		}
		if len(rows) != 1 || rows[0]["id"] != "u1" || !rows[0]["created_at"].(time.Time).Equal(now) {
			t.Errorf("unexpected multi-stmt rows: %+v", rows)
		}

		singleMapRows, err := ad.QueryRaw(ctx, "RETURN { total: 7 };", nil)
		if err != nil {
			t.Fatalf("QueryRaw single map failed: %v", err)
		}
		// CBOR decodes non-negative integers into uint64 when unmarshaling into any.
		if len(singleMapRows) != 1 || singleMapRows[0]["total"] != uint64(7) {
			t.Errorf("unexpected single map rows: %#v", singleMapRows)
		}

		scalarRows, err := ad.QueryRaw(ctx, "RETURN 42;", nil)
		if err != nil {
			t.Fatalf("QueryRaw scalar failed: %v", err)
		}
		if len(scalarRows) != 1 || scalarRows[0]["result"] != uint64(42) {
			t.Errorf("unexpected scalar rows: %#v", scalarRows)
		}

		_, err = ad.QueryRaw(ctx, "CREATE users:u1;", nil)
		if !errors.Is(err, adapter.ErrConflict) {
			t.Errorf("expected ErrConflict from QueryRaw statement error, got %v", err)
		}

		finalNoneRows, err := ad.QueryRaw(ctx, "UPDATE articles SET published = true; SELECT ONLY * FROM articles WHERE id = $missing;", map[string]any{"missing": "nope"})
		if err != nil {
			t.Fatalf("QueryRaw final-NONE failed: %v", err)
		}
		if finalNoneRows == nil || len(finalNoneRows) != 0 {
			t.Errorf("expected empty slice when final statement returns NONE, got %#v", finalNoneRows)
		}

		emptyRows, err := ad.QueryRaw(ctx, "SELECT * FROM empty;", nil)
		if err != nil {
			t.Fatalf("QueryRaw empty failed: %v", err)
		}
		if emptyRows == nil || len(emptyRows) != 0 {
			t.Errorf("expected non-nil empty slice, got %#v", emptyRows)
		}

		_ = mc
	})

	t.Run("QueryRaw participates in active transaction via txCtx and tx adapter", func(t *testing.T) {
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			switch call.Method {
			case "begin":
				return models.UUID{}, nil
			case "commit":
				return nil, nil
			case "query":
				return mockQueryOK([]map[string]any{{"ok": true}}), nil
			default:
				return nil, nil
			}
		})

		ad := surrealdb.New(db)
		err := ad.Transaction(ctx, func(txCtx context.Context, tx adapter.Adapter) error {
			rawExec, ok := tx.(adapter.RawExecutor)
			if !ok {
				t.Fatal("expected transactional surrealdb adapter to implement adapter.RawExecutor")
			}
			if _, err := rawExec.QueryRaw(txCtx, "SELECT * FROM users WHERE email = $email;", map[string]any{"email": "a@b.com"}); err != nil {
				return err
			}
			// Outer adapter with txCtx must also join the active transaction.
			if _, err := ad.QueryRaw(txCtx, "SELECT count() FROM users GROUP ALL;", nil); err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			t.Fatalf("Transaction with QueryRaw failed: %v", err)
		}

		queryWithTxn := 0
		for _, c := range mc.recordedCalls() {
			if c.Method == "query" {
				if c.Txn == nil {
					t.Errorf("expected QueryRaw inside Transaction to carry non-nil Txn: %+v", c)
				}
				queryWithTxn++
			}
		}
		if queryWithTxn != 2 {
			t.Errorf("expected 2 transactional query calls, got %d", queryWithTxn)
		}
	})
}
