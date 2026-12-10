package surrealdb_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/BladiCreator/go-modular-auth"
	"github.com/BladiCreator/go-modular-auth/adapter"
	"github.com/BladiCreator/go-modular-auth/adapter/bridge"
	"github.com/BladiCreator/go-modular-auth/adapters/surrealdb"
	"github.com/BladiCreator/go-modular-auth/schema"
	"github.com/BladiCreator/go-modular-auth/user"
	"github.com/fxamacker/cbor/v2"
	surreal "github.com/surrealdb/surrealdb.go"
	"github.com/surrealdb/surrealdb.go/pkg/connection"
	"github.com/surrealdb/surrealdb.go/pkg/connection/gorillaws"
	"github.com/surrealdb/surrealdb.go/pkg/models"
	"github.com/surrealdb/surrealdb.go/surrealcbor"
)

type recordedCall struct {
	Method  string
	Params  []any
	Session any
	Txn     any
}

type mockConn struct {
	*gorillaws.Connection
	mu      sync.Mutex
	closed  bool
	calls   []recordedCall
	handler func(call recordedCall) (any, error)
}

var _ connection.WebSocketConnection = (*mockConn)(nil)

func newMockDB(t *testing.T, handler func(call recordedCall) (any, error)) (*surreal.DB, *mockConn) {
	t.Helper()
	u, err := url.Parse("ws://localhost:8000/rpc")
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	mc := &mockConn{
		Connection: gorillaws.New(connection.NewConfig(u)),
		handler:    handler,
	}
	db, err := surreal.FromConnection(context.Background(), mc)
	if err != nil {
		t.Fatalf("FromConnection: %v", err)
	}
	return db, mc
}

func (m *mockConn) Connect(_ context.Context) error { return nil }

func (m *mockConn) Close(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}

func (m *mockConn) IsClosed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closed
}

func (m *mockConn) recordAndHandle(call recordedCall) (*connection.RPCResponse[cbor.RawMessage], error) {
	m.mu.Lock()
	m.calls = append(m.calls, call)
	h := m.handler
	m.mu.Unlock()

	var result any
	if h != nil {
		var err error
		result, err = h(call)
		if err != nil {
			return nil, err
		}
	}
	if result == nil {
		return &connection.RPCResponse[cbor.RawMessage]{}, nil
	}
	rawBytes, err := surrealcbor.Marshal(result)
	if err != nil {
		return nil, err
	}
	raw := cbor.RawMessage(rawBytes)
	return &connection.RPCResponse[cbor.RawMessage]{Result: &raw}, nil
}

func (m *mockConn) Send(_ context.Context, method string, params ...any) (*connection.RPCResponse[cbor.RawMessage], error) {
	return m.recordAndHandle(recordedCall{Method: method, Params: params})
}

func (m *mockConn) Call(_ context.Context, req *connection.RPCRequest) (*connection.RPCResponse[cbor.RawMessage], error) {
	return m.recordAndHandle(recordedCall{
		Method:  req.Method,
		Params:  req.Params,
		Session: req.Session,
		Txn:     req.Txn,
	})
}

func (m *mockConn) recordedCalls() []recordedCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]recordedCall, len(m.calls))
	copy(out, m.calls)
	return out
}

func mockQueryOK(result any) []map[string]any {
	return []map[string]any{
		{
			"status": "OK",
			"time":   "10µs",
			"result": result,
		},
	}
}

func TestInterfaceCompliance(t *testing.T) {
	var _ adapter.Adapter = (*surrealdb.Adapter)(nil)
	var _ adapter.SchemaExporter = (*surrealdb.Adapter)(nil)
	var _ adapter.Searcher = (*surrealdb.Adapter)(nil)
	var _ adapter.RawExecutor = (*surrealdb.Adapter)(nil)
}

func TestAdapterInstantiation(t *testing.T) {
	ad := surrealdb.New(nil)
	if ad == nil {
		t.Fatal("expected non-nil adapter")
	}

	// Schema registration should succeed even before DB is connected
	s := schema.New()
	m := schema.NewModel("user", "user", "id")
	_ = m.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
	_ = m.AddField(schema.Field{Name: "email", Type: schema.TypeString})
	_ = s.AddModel(m)

	if err := ad.RegisterSchema(context.Background(), s); err != nil {
		t.Fatalf("unexpected RegisterSchema error: %v", err)
	}
}

func TestAuthEngineIntegrationWithSurrealDBAdapter(t *testing.T) {
	ad := surrealdb.New(nil)
	engine, err := auth.New(auth.Config{
		Adapter: ad,
	})
	if err != nil {
		t.Fatalf("auth.New with surrealdb adapter failed: %v", err)
	}
	if engine == nil {
		t.Fatal("expected non-nil engine")
	}
}

func TestQueryWhereBuilder(t *testing.T) {
	q := adapter.Query{
		Model: "user",
		Where: []adapter.Condition{
			adapter.Eq("email", "test@example.com"),
			adapter.Eq("id", "usr_123"),
			adapter.Gt("age", 18),
			adapter.In("status", "active", "pending"),
			adapter.IsNull("deleted_at"),
			adapter.IsNotNull("created_at"),
		},
	}

	ad := surrealdb.New(nil)
	// FindMany on a nil db will fail cleanly when attempting query execution,
	// but lets us check that the syntax building doesn't panic.
	_, err := ad.FindMany(context.Background(), q)
	if err == nil {
		t.Fatal("expected error with nil db")
	}
	if !strings.Contains(err.Error(), "database connection is nil") {
		t.Fatalf("expected nil db error, got: %v", err)
	}
}

func TestErrorMapping(t *testing.T) {
	var ptrConflictErr error = &connection.ServerError{Kind: connection.KindAlreadyExists}
	var ptrValidationErr error = &connection.ServerError{Kind: connection.KindValidation, Message: "invalid field"}
	valValidationErr := connection.ServerError{Kind: connection.KindValidation, Message: "invalid value"}
	tests := []struct {
		name     string
		input    error
		expected error
	}{
		{
			name:     "already exists message",
			input:    errors.New("Database record `user:usr_1` already exists"),
			expected: adapter.ErrConflict,
		},
		{
			name:     "unique index violation",
			input:    errors.New("There was a problem with unique index `idx_user_email`"),
			expected: adapter.ErrConflict,
		},
		{
			name:     "surrealdb query unique index already contains",
			input:    errors.New("Database index `idx_users_email_unique` already contains 'alice@example.com', with record `users:u1`"),
			expected: adapter.ErrConflict,
		},
		{
			name:     "not found message",
			input:    errors.New("Record not found"),
			expected: adapter.ErrNotFound,
		},
		{
			name:     "connection KindAlreadyExists",
			input:    &connection.ServerError{Kind: connection.KindAlreadyExists},
			expected: adapter.ErrConflict,
		},
		{
			name:     "connection KindNotFound",
			input:    &connection.ServerError{Kind: connection.KindNotFound},
			expected: adapter.ErrNotFound,
		},
		{
			name:     "wrapped sentinel ErrNotFound",
			input:    fmt.Errorf("wrapped: %w", adapter.ErrNotFound),
			expected: adapter.ErrNotFound,
		},
		{
			name:     "wrapped sentinel ErrConflict",
			input:    fmt.Errorf("wrapped: %w", adapter.ErrConflict),
			expected: adapter.ErrConflict,
		},
		{
			name:     "wrapped pointer ServerError KindAlreadyExists",
			input:    fmt.Errorf("rpc wrapper: %w", ptrConflictErr),
			expected: adapter.ErrConflict,
		},
		{
			name:     "wrapped value ServerError KindNotFound",
			input:    fmt.Errorf("rpc wrapper: %w", connection.ServerError{Kind: connection.KindNotFound}),
			expected: adapter.ErrNotFound,
		},
		{
			name:     "unmapped pointer ServerError preserved without panic",
			input:    ptrValidationErr,
			expected: ptrValidationErr,
		},
		{
			name:     "unmapped value ServerError preserved without panic",
			input:    valValidationErr,
			expected: valValidationErr,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := surrealdb.MapError(tt.input)
			if !errors.Is(got, tt.expected) {
				t.Errorf("MapError(%v) = %v, want %v", tt.input, got, tt.expected)
			}
		})
	}
}

func TestModelDDLGeneration(t *testing.T) {
	ad := surrealdb.New(nil)
	s := schema.New()
	m := schema.NewModel("users", "users", "id")
	_ = m.AddField(schema.Field{
		Name:     "id",
		Type:     schema.TypeString,
		Required: true,
	})
	_ = m.AddField(schema.Field{
		Name:     "email",
		Type:     schema.TypeString,
		Required: true,
		Unique:   true,
	})
	_ = m.AddField(schema.Field{
		Name: "is_active",
		Type: schema.TypeBool,
	})
	_ = m.AddField(schema.Field{
		Name: "metadata",
		Type: schema.TypeJSON,
	})
	_ = s.AddModel(m)

	if err := ad.RegisterSchema(context.Background(), s); err != nil {
		t.Fatalf("RegisterSchema failed: %v", err)
	}

	// Migrate without DB connection should fail cleanly when attempting execution
	err := ad.Migrate(context.Background())
	if err == nil {
		t.Fatal("expected error attempting to execute DDL with nil DB")
	}
}

func TestExportSchema(t *testing.T) {
	ad := surrealdb.New(nil)
	ctx := context.Background()

	// 1. Should fail when no schema registered
	if _, err := ad.ExportSchema(ctx); err == nil {
		t.Fatal("expected error when exporting schema without registration")
	}

	// 2. Register valid schema with multiple models and fields
	s := schema.New()
	mUsers := schema.NewModel("users", "users", "id")
	_ = mUsers.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
	_ = mUsers.AddField(schema.Field{Name: "email", Type: schema.TypeString, Required: true, Unique: true})
	_ = mUsers.AddField(schema.Field{Name: "name", Type: schema.TypeString})
	_ = s.AddModel(mUsers)

	mSessions := schema.NewModel("sessions", "sessions", "id")
	_ = mSessions.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
	_ = mSessions.AddField(schema.Field{Name: "token", Type: schema.TypeString, Required: true, Unique: true})
	_ = mSessions.AddField(schema.Field{Name: "user_id", Type: schema.TypeString, Required: true})
	_ = s.AddModel(mSessions)

	if err := ad.RegisterSchema(ctx, s); err != nil {
		t.Fatalf("RegisterSchema failed: %v", err)
	}

	stmts1, err := ad.ExportSchema(ctx)
	if err != nil {
		t.Fatalf("ExportSchema failed: %v", err)
	}
	if len(stmts1) == 0 {
		t.Fatal("expected non-empty DDL statements")
	}

	// 3. Verify deterministic output (repeated calls yield identical ordering)
	stmts2, err := ad.ExportSchema(ctx)
	if err != nil {
		t.Fatalf("second ExportSchema failed: %v", err)
	}
	if len(stmts1) != len(stmts2) {
		t.Fatalf("expected identical length: %d vs %d", len(stmts1), len(stmts2))
	}
	for i := range stmts1 {
		if stmts1[i] != stmts2[i] {
			t.Fatalf("non-deterministic output at statement %d: %q vs %q", i, stmts1[i], stmts2[i])
		}
	}

	// Check that specific expected DDL statements are present (SCHEMAFULL by default)
	joined := strings.Join(stmts1, "\n")
	expectedSubstrings := []string{
		"DEFINE TABLE IF NOT EXISTS users SCHEMAFULL;",
		"DEFINE FIELD IF NOT EXISTS `email` ON TABLE users TYPE string;",
		"DEFINE INDEX IF NOT EXISTS idx_users_email_unique ON TABLE users FIELDS `email` UNIQUE;",
		"DEFINE TABLE IF NOT EXISTS sessions SCHEMAFULL;",
		"DEFINE FIELD IF NOT EXISTS `token` ON TABLE sessions TYPE string;",
	}
	for _, expected := range expectedSubstrings {
		if !strings.Contains(joined, expected) {
			t.Errorf("missing expected DDL substring %q in:\n%s", expected, joined)
		}
	}

	// 4. Verify WithSchemaless(true) opt-out
	schemalessAd := surrealdb.New(nil, surrealdb.WithSchemaless(true))
	if err := schemalessAd.RegisterSchema(ctx, s); err != nil {
		t.Fatalf("RegisterSchema (schemaless) failed: %v", err)
	}
	schemalessStmts, err := schemalessAd.ExportSchema(ctx)
	if err != nil {
		t.Fatalf("ExportSchema (schemaless) failed: %v", err)
	}
	schemalessJoined := strings.Join(schemalessStmts, "\n")
	if !strings.Contains(schemalessJoined, "DEFINE TABLE IF NOT EXISTS users SCHEMALESS;") {
		t.Errorf("expected SCHEMALESS when WithSchemaless(true) is set, got:\n%s", schemalessJoined)
	}
}

func newCustomPKSchema(t *testing.T) *schema.Schema {
	t.Helper()
	s := schema.New()
	m := schema.NewModel("oauth_states", "auth_oauth_states", "state")
	if err := m.AddField(schema.Field{Name: "state", Type: schema.TypeString, Required: true}); err != nil {
		t.Fatalf("AddField state: %v", err)
	}
	if err := m.AddField(schema.Field{Name: "provider", Type: schema.TypeString, Required: true}); err != nil {
		t.Fatalf("AddField provider: %v", err)
	}
	if err := m.AddField(schema.Field{Name: "redirectURI", DBName: "redirect_uri", Type: schema.TypeString, Required: true}); err != nil {
		t.Fatalf("AddField redirectURI: %v", err)
	}
	if err := s.AddModel(m); err != nil {
		t.Fatalf("AddModel: %v", err)
	}
	return s
}

func TestSchemaMetadataAndCustomPK(t *testing.T) {
	ctx := context.Background()

	t.Run("DDL skips non-id PrimaryKey and uses TableName and EffectiveDBName", func(t *testing.T) {
		ad := surrealdb.New(nil)
		if err := ad.RegisterSchema(ctx, newCustomPKSchema(t)); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		stmts, err := ad.ExportSchema(ctx)
		if err != nil {
			t.Fatalf("ExportSchema: %v", err)
		}
		joined := strings.Join(stmts, "\n")

		if strings.Contains(joined, "DEFINE FIELD IF NOT EXISTS `state`") {
			t.Errorf("expected custom PrimaryKey 'state' to be omitted from DEFINE FIELD, got:\n%s", joined)
		}
		if !strings.Contains(joined, "ON TABLE auth_oauth_states") {
			t.Errorf("expected custom TableName 'auth_oauth_states' in DDL, got:\n%s", joined)
		}
		if !strings.Contains(joined, "DEFINE FIELD IF NOT EXISTS `redirect_uri` ON TABLE auth_oauth_states") {
			t.Errorf("expected EffectiveDBName 'redirect_uri' in DDL, got:\n%s", joined)
		}
	})

	t.Run("Create maps TableName, custom PK, and EffectiveDBName", func(t *testing.T) {
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			return map[string]any{
				"id":           models.NewRecordID("auth_oauth_states", "st_999"),
				"provider":     "github",
				"redirect_uri": "https://app.example.com/cb",
			}, nil
		})
		ad := surrealdb.New(db)
		if err := ad.RegisterSchema(ctx, newCustomPKSchema(t)); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		created, err := ad.Create(ctx, "oauth_states", map[string]any{
			"state":       "st_999",
			"provider":    "github",
			"redirectURI": "https://app.example.com/cb",
		})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}

		calls := mc.recordedCalls()
		if len(calls) != 1 || calls[0].Method != "create" {
			t.Fatalf("expected 1 create call, got %+v", calls)
		}
		wantRecID := models.NewRecordID("auth_oauth_states", "st_999")
		if !reflect.DeepEqual(calls[0].Params[0], wantRecID) {
			t.Errorf("Create target = %#v, want %#v", calls[0].Params[0], wantRecID)
		}
		payload, ok := calls[0].Params[1].(map[string]any)
		if !ok {
			t.Fatalf("expected payload map, got %T", calls[0].Params[1])
		}
		if _, exists := payload["state"]; exists {
			t.Errorf("expected 'state' PK to be excluded from payload: %+v", payload)
		}
		if _, exists := payload["id"]; exists {
			t.Errorf("expected 'id' to be excluded from payload: %+v", payload)
		}
		if payload["redirect_uri"] != "https://app.example.com/cb" {
			t.Errorf("expected EffectiveDBName 'redirect_uri' in payload, got %+v", payload)
		}
		if _, exists := payload["redirectURI"]; exists {
			t.Errorf("expected logical 'redirectURI' not in payload, got %+v", payload)
		}

		if created["state"] != "st_999" {
			t.Errorf("normalized PK 'state' = %v, want 'st_999' (full row: %+v)", created["state"], created)
		}
		if _, hasRawID := created["id"]; hasRawID {
			t.Errorf("expected raw 'id' key omitted when PK is 'state', got %+v", created)
		}
		if created["redirectURI"] != "https://app.example.com/cb" {
			t.Errorf("normalized 'redirectURI' = %v, want 'https://app.example.com/cb' (full row: %+v)", created["redirectURI"], created)
		}
	})

	t.Run("FindMany maps TableName, custom PK in WHERE and SortBy, and EffectiveDBName", func(t *testing.T) {
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			return mockQueryOK([]map[string]any{
				{
					"id":           models.NewRecordID("auth_oauth_states", "st_1"),
					"provider":     "google",
					"redirect_uri": "https://app.example.com/google",
				},
			}), nil
		})
		ad := surrealdb.New(db)
		if err := ad.RegisterSchema(ctx, newCustomPKSchema(t)); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		rows, err := ad.FindMany(ctx, adapter.Query{
			Model: "oauth_states",
			Where: []adapter.Condition{
				adapter.Eq("state", "st_1"),
				adapter.Eq("redirectURI", "https://app.example.com/google"),
			},
			SortBy: "state",
			Desc:   true,
		})
		if err != nil {
			t.Fatalf("FindMany: %v", err)
		}

		calls := mc.recordedCalls()
		if len(calls) != 1 || calls[0].Method != "query" {
			t.Fatalf("expected 1 query call, got %+v", calls)
		}
		sqlStr, _ := calls[0].Params[0].(string)
		vars, _ := calls[0].Params[1].(map[string]any)

		wantSQL := "SELECT * FROM auth_oauth_states WHERE `id` = $p_0 AND `redirect_uri` = $p_1 ORDER BY `id` DESC"
		if sqlStr != wantSQL {
			t.Errorf("FindMany SQL = %q, want %q", sqlStr, wantSQL)
		}
		wantID := models.NewRecordID("auth_oauth_states", "st_1")
		if !reflect.DeepEqual(vars["p_0"], wantID) {
			t.Errorf("vars[p_0] = %#v, want %#v", vars["p_0"], wantID)
		}
		if vars["p_1"] != "https://app.example.com/google" {
			t.Errorf("vars[p_1] = %#v, want URL string", vars["p_1"])
		}

		if len(rows) != 1 || rows[0]["state"] != "st_1" || rows[0]["redirectURI"] != "https://app.example.com/google" {
			t.Errorf("unexpected normalized rows: %+v", rows)
		}
	})

	t.Run("Update, Delete, and Count map TableName, custom PK, and EffectiveDBName", func(t *testing.T) {
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			sqlStr, _ := call.Params[0].(string)
			if strings.HasPrefix(sqlStr, "SELECT count()") {
				return mockQueryOK([]map[string]any{{"count": int64(2)}}), nil
			}
			return mockQueryOK([]map[string]any{{"id": models.NewRecordID("auth_oauth_states", "st_1")}}), nil
		})
		ad := surrealdb.New(db)
		if err := ad.RegisterSchema(ctx, newCustomPKSchema(t)); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		updated, err := ad.Update(ctx, "oauth_states",
			[]adapter.Condition{
				adapter.Eq("state", "st_1"),
				adapter.Eq("provider", "github"),
			},
			map[string]any{
				"state":       "st_should_ignore",
				"id":          "id_should_ignore",
				"redirectURI": "https://new.example.com/cb",
			},
		)
		if err != nil {
			t.Fatalf("Update: %v", err)
		}
		if updated != 1 {
			t.Errorf("updated = %d, want 1", updated)
		}

		deleted, err := ad.Delete(ctx, "oauth_states", []adapter.Condition{
			adapter.Eq("redirectURI", "https://new.example.com/cb"),
		})
		if err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if deleted != 1 {
			t.Errorf("deleted = %d, want 1", deleted)
		}

		cnt, err := ad.Count(ctx, "oauth_states", []adapter.Condition{
			adapter.In("state", "st_1", "st_2"),
		})
		if err != nil {
			t.Fatalf("Count: %v", err)
		}
		if cnt != 2 {
			t.Errorf("count = %d, want 2", cnt)
		}

		calls := mc.recordedCalls()
		if len(calls) != 3 {
			t.Fatalf("expected 3 calls, got %d", len(calls))
		}

		// Verify Update SQL & payload
		updSQL, _ := calls[0].Params[0].(string)
		updVars, _ := calls[0].Params[1].(map[string]any)
		if !strings.HasPrefix(updSQL, "UPDATE auth_oauth_states MERGE $update_content WHERE `id` = $p_0 AND `provider` = $p_1") {
			t.Errorf("unexpected Update SQL: %q", updSQL)
		}
		updContent, _ := updVars["update_content"].(map[string]any)
		if _, hasState := updContent["state"]; hasState {
			t.Errorf("expected 'state' excluded from update_content: %+v", updContent)
		}
		if updContent["redirect_uri"] != "https://new.example.com/cb" {
			t.Errorf("expected 'redirect_uri' in update_content, got %+v", updContent)
		}

		// Verify Delete SQL
		delSQL, _ := calls[1].Params[0].(string)
		if !strings.HasPrefix(delSQL, "DELETE FROM auth_oauth_states WHERE `redirect_uri` = $p_0") {
			t.Errorf("unexpected Delete SQL: %q", delSQL)
		}

		// Verify Count SQL & RecordID slice coercion on custom PK
		cntSQL, _ := calls[2].Params[0].(string)
		cntVars, _ := calls[2].Params[1].(map[string]any)
		if cntSQL != "SELECT count() FROM auth_oauth_states WHERE `id` IN $p_0 GROUP ALL;" {
			t.Errorf("unexpected Count SQL: %q", cntSQL)
		}
		wantSlice := []any{
			models.NewRecordID("auth_oauth_states", "st_1"),
			models.NewRecordID("auth_oauth_states", "st_2"),
		}
		if !reflect.DeepEqual(cntVars["p_0"], wantSlice) {
			t.Errorf("Count p_0 = %#v, want %#v", cntVars["p_0"], wantSlice)
		}
	})
}

func newRichSurreal3Schema(t *testing.T) *schema.Schema {
	t.Helper()
	s := schema.New()

	users := schema.NewModel("users", "app_users", "id")
	_ = users.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
	_ = users.AddField(schema.Field{Name: "role", Type: schema.TypeString, Required: true, Default: "member"})
	_ = users.AddField(schema.Field{Name: "active", Type: schema.TypeBool, Required: true, Default: true})
	_ = users.AddField(schema.Field{Name: "login_count", Type: schema.TypeInt64, Required: true, Default: 0})
	_ = s.AddModel(users)

	orgs := schema.NewModel("organizations", "app_orgs", "id")
	_ = orgs.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
	_ = orgs.AddField(schema.Field{Name: "slug", Type: schema.TypeString, Required: true, Unique: true})
	_ = s.AddModel(orgs)

	passkeys := schema.NewModel("passkeys", "app_passkeys", "id")
	_ = passkeys.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
	_ = passkeys.AddField(schema.Field{
		Name:     "user_id",
		Type:     schema.TypeString,
		Required: true,
		Indexed:  true,
		References: &schema.Reference{
			Model:    "users",
			Field:    "id",
			OnDelete: "CASCADE",
		},
	})
	_ = passkeys.AddField(schema.Field{
		Name:     "org_id",
		Type:     schema.TypeString,
		Required: false,
		References: &schema.Reference{
			Model:    "organizations",
			Field:    "id",
			OnDelete: "SET NULL",
		},
	})
	_ = passkeys.AddField(schema.Field{
		Name:     "inviter_id",
		Type:     schema.TypeString,
		Required: false,
		References: &schema.Reference{
			Model:    "users",
			Field:    "id",
			OnDelete: "RESTRICT",
		},
	})
	_ = passkeys.AddField(schema.Field{
		Name:     "auditor_id",
		Type:     schema.TypeString,
		Required: false,
		References: &schema.Reference{
			Model: "users",
			Field: "id",
		},
	})
	_ = passkeys.AddField(schema.Field{Name: "public_key", Type: schema.TypeBytes, Required: true})
	_ = passkeys.AddField(schema.Field{Name: "created_at", Type: schema.TypeTime, Required: true})
	_ = passkeys.AddField(schema.Field{Name: "revoked_at", Type: schema.TypeTime, Required: false})
	_ = passkeys.AddField(schema.Field{Name: "aaguid", Type: schema.TypeString, Indexed: true})
	passkeys.Indexes = append(passkeys.Indexes, schema.Index{
		Name:   "idx_custom_aaguid",
		Fields: []string{"aaguid"},
	})
	_ = s.AddModel(passkeys)

	return s
}

func TestSurreal3DDLAndCBORCoercion(t *testing.T) {
	ctx := context.Background()
	s := newRichSurreal3Schema(t)

	t.Run("DDL emits record links, REFERENCE ON DELETE actions, indexes, and safe defaults", func(t *testing.T) {
		ad := surrealdb.New(nil)
		if err := ad.RegisterSchema(ctx, s); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		stmts, err := ad.ExportSchema(ctx)
		if err != nil {
			t.Fatalf("ExportSchema: %v", err)
		}
		joined := strings.Join(stmts, "\n")

		wantLines := []string{
			"DEFINE TABLE IF NOT EXISTS app_passkeys SCHEMAFULL;",
			"DEFINE FIELD IF NOT EXISTS `user_id` ON TABLE app_passkeys TYPE record<app_users> REFERENCE ON DELETE CASCADE;",
			"DEFINE FIELD IF NOT EXISTS `org_id` ON TABLE app_passkeys TYPE option<record<app_orgs>> REFERENCE ON DELETE UNSET;",
			"DEFINE FIELD IF NOT EXISTS `inviter_id` ON TABLE app_passkeys TYPE option<record<app_users>> REFERENCE ON DELETE REJECT;",
			"DEFINE FIELD IF NOT EXISTS `auditor_id` ON TABLE app_passkeys TYPE option<record<app_users>> REFERENCE ON DELETE IGNORE;",
			"DEFINE INDEX IF NOT EXISTS idx_app_passkeys_user_id ON TABLE app_passkeys FIELDS `user_id`;",
			"DEFINE FIELD IF NOT EXISTS `role` ON TABLE app_users TYPE string DEFAULT \"member\";",
			"DEFINE FIELD IF NOT EXISTS `active` ON TABLE app_users TYPE bool DEFAULT true;",
			"DEFINE FIELD IF NOT EXISTS `login_count` ON TABLE app_users TYPE int DEFAULT 0;",
		}
		for _, want := range wantLines {
			if !strings.Contains(joined, want) {
				t.Errorf("missing expected DDL line:\n  want: %s\n  got:\n%s", want, joined)
			}
		}

		// Explicit single-field index idx_custom_aaguid already covers aaguid; avoid duplicate auto-index
		if strings.Contains(joined, "idx_app_passkeys_aaguid") {
			t.Errorf("expected duplicate auto-index idx_app_passkeys_aaguid to be skipped when explicit single-field index exists:\n%s", joined)
		}
		if strings.Contains(joined, "option<record<app_orgs> | null>") {
			t.Errorf("option<record<...>> must not contain '| null':\n%s", joined)
		}

		// Verify WithDisableReferences(true) omits REFERENCE ON DELETE while preserving record<table>
		noRefAd := surrealdb.New(nil, surrealdb.WithDisableReferences(true))
		if err := noRefAd.RegisterSchema(ctx, s); err != nil {
			t.Fatalf("RegisterSchema (noRef): %v", err)
		}
		noRefStmts, err := noRefAd.ExportSchema(ctx)
		if err != nil {
			t.Fatalf("ExportSchema (noRef): %v", err)
		}
		noRefJoined := strings.Join(noRefStmts, "\n")
		if strings.Contains(noRefJoined, "REFERENCE") {
			t.Errorf("expected REFERENCE omitted when WithDisableReferences(true), got:\n%s", noRefJoined)
		}
		if !strings.Contains(noRefJoined, "DEFINE FIELD IF NOT EXISTS `user_id` ON TABLE app_passkeys TYPE record<app_users>;") {
			t.Errorf("expected record<app_users> preserved when DisableReferences is true, got:\n%s", noRefJoined)
		}
	})

	t.Run("Create and Update coerce References, TypeTime, TypeBytes base64, and nil to models.None", func(t *testing.T) {
		rawKey := []byte{0x01, 0x02, 0xfe, 0xff, 0x42}
		b64Key := base64.StdEncoding.EncodeToString(rawKey)
		now := time.Date(2026, 11, 20, 12, 30, 0, 0, time.UTC)
		var typedNilTime *time.Time

		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			if call.Method == "create" {
				return map[string]any{
					"id":         models.NewRecordID("app_passkeys", "pk_1"),
					"user_id":    models.NewRecordID("app_users", "usr_42"),
					"org_id":     models.None,
					"inviter_id": models.None,
					"public_key": rawKey,
					"created_at": models.CustomDateTime{Time: now},
					"revoked_at": models.None,
				}, nil
			}
			return mockQueryOK([]map[string]any{{"id": models.NewRecordID("app_passkeys", "pk_1")}}), nil
		})
		ad := surrealdb.New(db)
		if err := ad.RegisterSchema(ctx, s); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		created, err := ad.Create(ctx, "passkeys", map[string]any{
			"id":         "pk_1",
			"user_id":    "usr_42",
			"org_id":     "",
			"inviter_id": nil,
			"public_key": b64Key,
			"created_at": now.Format(time.RFC3339Nano),
			"revoked_at": typedNilTime,
		})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}

		calls := mc.recordedCalls()
		if len(calls) != 1 {
			t.Fatalf("expected 1 call, got %d", len(calls))
		}
		payload := calls[0].Params[1].(map[string]any)

		if !reflect.DeepEqual(payload["user_id"], models.NewRecordID("app_users", "usr_42")) {
			t.Errorf("payload[user_id] = %#v, want RecordID app_users:usr_42", payload["user_id"])
		}
		if payload["org_id"] != models.None {
			t.Errorf("payload[org_id] = %#v, want models.None for empty optional reference", payload["org_id"])
		}
		if payload["inviter_id"] != models.None {
			t.Errorf("payload[inviter_id] = %#v, want models.None for nil optional reference", payload["inviter_id"])
		}
		if payload["revoked_at"] != models.None {
			t.Errorf("payload[revoked_at] = %#v, want models.None for typed-nil *time.Time", payload["revoked_at"])
		}
		if gotBytes, ok := payload["public_key"].([]byte); !ok || !bytes.Equal(gotBytes, rawKey) {
			t.Errorf("payload[public_key] = %#v, want decoded []byte %v", payload["public_key"], rawKey)
		}
		if gotDT, ok := payload["created_at"].(models.CustomDateTime); !ok || !gotDT.Time.Equal(now) {
			t.Errorf("payload[created_at] = %#v, want CustomDateTime(%v)", payload["created_at"], now)
		}

		// Verify read normalization
		if created["id"] != "pk_1" {
			t.Errorf("created[id] = %v, want pk_1", created["id"])
		}
		if created["user_id"] != "usr_42" {
			t.Errorf("created[user_id] = %#v, want unwrapped string usr_42", created["user_id"])
		}
		if created["org_id"] != nil {
			t.Errorf("created[org_id] = %#v, want nil from CustomNil", created["org_id"])
		}
		if created["revoked_at"] != nil {
			t.Errorf("created[revoked_at] = %#v, want nil from CustomNil", created["revoked_at"])
		}
		if gotTime, ok := created["created_at"].(time.Time); !ok || !gotTime.Equal(now) {
			t.Errorf("created[created_at] = %#v, want time.Time(%v)", created["created_at"], now)
		}
	})

	t.Run("buildWhere coerces Reference RecordIDs and TypeTime values", func(t *testing.T) {
		cutoff := time.Date(2026, 11, 20, 15, 0, 0, 0, time.UTC)

		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			return mockQueryOK([]map[string]any{}), nil
		})
		ad := surrealdb.New(db)
		if err := ad.RegisterSchema(ctx, s); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		_, err := ad.FindMany(ctx, adapter.Query{
			Model: "passkeys",
			Where: []adapter.Condition{
				adapter.Eq("user_id", "usr_42"),
				adapter.In("org_id", "org_1", "org_2"),
				adapter.Lt("created_at", cutoff),
				adapter.Gt("revoked_at", "2026-11-20T00:00:00Z"),
			},
		})
		if err != nil {
			t.Fatalf("FindMany: %v", err)
		}

		calls := mc.recordedCalls()
		vars := calls[0].Params[1].(map[string]any)

		if !reflect.DeepEqual(vars["p_0"], models.NewRecordID("app_users", "usr_42")) {
			t.Errorf("vars[p_0] (user_id Eq) = %#v, want RecordID app_users:usr_42", vars["p_0"])
		}
		wantOrgSlice := []any{
			models.NewRecordID("app_orgs", "org_1"),
			models.NewRecordID("app_orgs", "org_2"),
		}
		if !reflect.DeepEqual(vars["p_1"], wantOrgSlice) {
			t.Errorf("vars[p_1] (org_id In) = %#v, want %#v", vars["p_1"], wantOrgSlice)
		}
		if gotDT, ok := vars["p_2"].(models.CustomDateTime); !ok || !gotDT.Time.Equal(cutoff) {
			t.Errorf("vars[p_2] (created_at Lt time.Time) = %#v, want CustomDateTime(%v)", vars["p_2"], cutoff)
		}
		wantRevoked, _ := time.Parse(time.RFC3339, "2026-11-20T00:00:00Z")
		if gotDT, ok := vars["p_3"].(models.CustomDateTime); !ok || !gotDT.Time.Equal(wantRevoked) {
			t.Errorf("vars[p_3] (revoked_at Gt RFC3339) = %#v, want CustomDateTime(%v)", vars["p_3"], wantRevoked)
		}
	})
}

func TestDirectRecordIDAndQueryOperators(t *testing.T) {
	ctx := context.Background()

	t.Run("FindOne single-PK equality uses direct surreal.Select", func(t *testing.T) {
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			if call.Method != "select" {
				t.Fatalf("expected RPC method 'select', got %q", call.Method)
			}
			rec, ok := call.Params[0].(models.RecordID)
			if !ok {
				t.Fatalf("expected RecordID param, got %T", call.Params[0])
			}
			if rec.ID == "missing" {
				return nil, nil
			}
			return map[string]any{
				"id":           models.NewRecordID("auth_oauth_states", rec.ID),
				"provider":     "github",
				"redirect_uri": "https://app.example.com/cb",
			}, nil
		})
		ad := surrealdb.New(db)
		if err := ad.RegisterSchema(ctx, newCustomPKSchema(t)); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		got, err := ad.FindOne(ctx, "oauth_states", []adapter.Condition{
			adapter.Eq("state", "st_fast"),
		})
		if err != nil {
			t.Fatalf("FindOne: %v", err)
		}
		if got["state"] != "st_fast" || got["redirectURI"] != "https://app.example.com/cb" {
			t.Errorf("unexpected FindOne result: %+v", got)
		}

		_, err = ad.FindOne(ctx, "oauth_states", []adapter.Condition{
			adapter.Eq("state", "missing"),
		})
		if !errors.Is(err, adapter.ErrNotFound) {
			t.Errorf("FindOne missing err = %v, want ErrNotFound", err)
		}

		calls := mc.recordedCalls()
		if len(calls) != 2 || calls[0].Method != "select" || calls[1].Method != "select" {
			t.Errorf("expected 2 direct 'select' RPC calls, got %+v", calls)
		}
	})

	t.Run("Update single-PK equality uses UPDATE ONLY ... RETURN id", func(t *testing.T) {
		var callIdx int
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			callIdx++
			if callIdx == 1 {
				// Single object returned by UPDATE ONLY when record exists
				return mockQueryOK(map[string]any{
					"id": models.NewRecordID("auth_oauth_states", "st_1"),
				}), nil
			}
			if callIdx == 2 {
				// NONE returned when missing
				return mockQueryOK(nil), nil
			}
			// SurrealDB v3 ONLY error when 0 rows matched
			return []map[string]any{
				{
					"status": "ERR",
					"time":   "5µs",
					"result": "Expected a single result output when using the ONLY keyword",
				},
			}, nil
		})
		ad := surrealdb.New(db)
		if err := ad.RegisterSchema(ctx, newCustomPKSchema(t)); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		n1, err := ad.Update(ctx, "oauth_states",
			[]adapter.Condition{adapter.Eq("state", "st_1")},
			map[string]any{"provider": "gitlab"},
		)
		if err != nil || n1 != 1 {
			t.Fatalf("Update existing = (%d, %v), want (1, nil)", n1, err)
		}

		n2, err := ad.Update(ctx, "oauth_states",
			[]adapter.Condition{adapter.Eq("state", "st_none")},
			map[string]any{"provider": "gitlab"},
		)
		if err != nil || n2 != 0 {
			t.Fatalf("Update missing (NONE) = (%d, %v), want (0, nil)", n2, err)
		}

		n3, err := ad.Update(ctx, "oauth_states",
			[]adapter.Condition{adapter.Eq("state", "st_only_err")},
			map[string]any{"provider": "gitlab"},
		)
		if err != nil || n3 != 0 {
			t.Fatalf("Update missing (ONLY error) = (%d, %v), want (0, nil)", n3, err)
		}

		calls := mc.recordedCalls()
		sql0, _ := calls[0].Params[0].(string)
		vars0, _ := calls[0].Params[1].(map[string]any)
		wantSQL := "UPDATE ONLY $target_id MERGE $update_content RETURN id;"
		if sql0 != wantSQL {
			t.Errorf("single-PK Update SQL = %q, want %q", sql0, wantSQL)
		}
		if !reflect.DeepEqual(vars0["target_id"], models.NewRecordID("auth_oauth_states", "st_1")) {
			t.Errorf("target_id = %#v, want RecordID auth_oauth_states:st_1", vars0["target_id"])
		}
	})

	t.Run("Delete single-PK equality uses DELETE ONLY ... RETURN BEFORE", func(t *testing.T) {
		var callIdx int
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			callIdx++
			if callIdx == 1 {
				return mockQueryOK(map[string]any{
					"id":       models.NewRecordID("auth_oauth_states", "st_1"),
					"provider": "github",
				}), nil
			}
			return mockQueryOK(nil), nil
		})
		ad := surrealdb.New(db)
		if err := ad.RegisterSchema(ctx, newCustomPKSchema(t)); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		n1, err := ad.Delete(ctx, "oauth_states", []adapter.Condition{adapter.Eq("state", "st_1")})
		if err != nil || n1 != 1 {
			t.Fatalf("Delete existing = (%d, %v), want (1, nil)", n1, err)
		}

		n2, err := ad.Delete(ctx, "oauth_states", []adapter.Condition{adapter.Eq("state", "st_missing")})
		if err != nil || n2 != 0 {
			t.Fatalf("Delete missing = (%d, %v), want (0, nil)", n2, err)
		}

		calls := mc.recordedCalls()
		sql0, _ := calls[0].Params[0].(string)
		wantSQL := "DELETE ONLY $target_id RETURN BEFORE;"
		if sql0 != wantSQL {
			t.Errorf("single-PK Delete SQL = %q, want %q", sql0, wantSQL)
		}
	})

	t.Run("Bulk Update and Delete use lightweight RETURN id", func(t *testing.T) {
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			return mockQueryOK([]map[string]any{
				{"id": models.NewRecordID("auth_oauth_states", "st_1")},
				{"id": models.NewRecordID("auth_oauth_states", "st_2")},
			}), nil
		})
		ad := surrealdb.New(db)
		if err := ad.RegisterSchema(ctx, newCustomPKSchema(t)); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		nUpd, err := ad.Update(ctx, "oauth_states",
			[]adapter.Condition{adapter.Eq("provider", "github")},
			map[string]any{"redirectURI": "https://updated.example.com"},
		)
		if err != nil || nUpd != 2 {
			t.Fatalf("bulk Update = (%d, %v), want (2, nil)", nUpd, err)
		}

		nDel, err := ad.Delete(ctx, "oauth_states", []adapter.Condition{
			adapter.Eq("provider", "github"),
		})
		if err != nil || nDel != 2 {
			t.Fatalf("bulk Delete = (%d, %v), want (2, nil)", nDel, err)
		}

		calls := mc.recordedCalls()
		updSQL, _ := calls[0].Params[0].(string)
		delSQL, _ := calls[1].Params[0].(string)
		if !strings.HasSuffix(updSQL, " RETURN id;") {
			t.Errorf("bulk Update SQL should end with ' RETURN id;', got %q", updSQL)
		}
		if !strings.HasSuffix(delSQL, " RETURN $before.id AS id;") {
			t.Errorf("bulk Delete SQL should end with ' RETURN $before.id AS id;', got %q", delSQL)
		}
	})

	t.Run("OpIn flattens typed and nested slices and handles empty slices safely", func(t *testing.T) {
		tests := []struct {
			name      string
			cond      adapter.Condition
			wantSQL   string
			wantParam any
			hasParam  bool
		}{
			{
				name:     "nested string slice via adapter.In",
				cond:     adapter.In("state", []string{"s1", "s2"}),
				wantSQL:  "SELECT * FROM auth_oauth_states WHERE `id` IN $p_0",
				hasParam: true,
				wantParam: []any{
					models.NewRecordID("auth_oauth_states", "s1"),
					models.NewRecordID("auth_oauth_states", "s2"),
				},
			},
			{
				name:      "direct int64 slice",
				cond:      adapter.Condition{Field: "age", Operator: adapter.OpIn, Value: []int64{21, 34}},
				wantSQL:   "SELECT * FROM auth_oauth_states WHERE `age` IN $p_0",
				hasParam:  true,
				wantParam: []any{int64(21), int64(34)},
			},
			{
				name:     "empty nested slice emits false without parameter",
				cond:     adapter.In("state", []string{}),
				wantSQL:  "SELECT * FROM auth_oauth_states WHERE false",
				hasParam: false,
			},
			{
				name:     "empty variadic adapter.In emits false without parameter",
				cond:     adapter.In("provider"),
				wantSQL:  "SELECT * FROM auth_oauth_states WHERE false",
				hasParam: false,
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				db, mc := newMockDB(t, func(call recordedCall) (any, error) {
					return mockQueryOK([]map[string]any{}), nil
				})
				ad := surrealdb.New(db)
				_ = ad.RegisterSchema(ctx, newCustomPKSchema(t))

				if _, err := ad.FindMany(ctx, adapter.Query{
					Model: "oauth_states",
					Where: []adapter.Condition{tt.cond},
				}); err != nil {
					t.Fatalf("FindMany: %v", err)
				}

				call := mc.recordedCalls()[0]
				gotSQL, _ := call.Params[0].(string)
				gotVars, _ := call.Params[1].(map[string]any)
				if gotSQL != tt.wantSQL {
					t.Errorf("SQL = %q, want %q", gotSQL, tt.wantSQL)
				}
				if tt.hasParam {
					if !reflect.DeepEqual(gotVars["p_0"], tt.wantParam) {
						t.Errorf("vars[p_0] = %#v, want %#v", gotVars["p_0"], tt.wantParam)
					}
				} else if _, exists := gotVars["p_0"]; exists {
					t.Errorf("expected no p_0 parameter for empty slice, got %+v", gotVars)
				}
			})
		}
	})

	t.Run("OpLike translates SQL wildcards into SurrealDB 2.x/3.x string functions", func(t *testing.T) {
		tests := []struct {
			name      string
			pattern   string
			wantWhere string
			wantParam string
		}{
			{
				name:      "contains %sub%",
				pattern:   "%admin%",
				wantWhere: "string::contains(`provider`, $p_0)",
				wantParam: "admin",
			},
			{
				name:      "starts_with pre%",
				pattern:   "git%",
				wantWhere: "string::starts_with(`provider`, $p_0)",
				wantParam: "git",
			},
			{
				name:      "ends_with %suf",
				pattern:   "%.example.com",
				wantWhere: "string::ends_with(`provider`, $p_0)",
				wantParam: ".example.com",
			},
			{
				name:      "complex pattern with underscore and regex metachars uses string::matches",
				pattern:   "user_%@sub.domain+1.org",
				wantWhere: "string::matches(`provider`, $p_0)",
				wantParam: `(?s)^user..*@sub\.domain\+1\.org$`,
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				db, mc := newMockDB(t, func(call recordedCall) (any, error) {
					return mockQueryOK([]map[string]any{}), nil
				})
				ad := surrealdb.New(db)
				_ = ad.RegisterSchema(ctx, newCustomPKSchema(t))

				if _, err := ad.FindMany(ctx, adapter.Query{
					Model: "oauth_states",
					Where: []adapter.Condition{
						{Field: "provider", Operator: adapter.OpLike, Value: tt.pattern},
					},
				}); err != nil {
					t.Fatalf("FindMany: %v", err)
				}

				call := mc.recordedCalls()[0]
				gotSQL, _ := call.Params[0].(string)
				gotVars, _ := call.Params[1].(map[string]any)
				wantSQL := "SELECT * FROM auth_oauth_states WHERE " + tt.wantWhere
				if gotSQL != wantSQL {
					t.Errorf("SQL = %q, want %q", gotSQL, wantSQL)
				}
				if gotVars["p_0"] != tt.wantParam {
					t.Errorf("vars[p_0] = %q, want %q", gotVars["p_0"], tt.wantParam)
				}
				if strings.Contains(gotSQL, " ~ ") {
					t.Errorf("legacy SurrealDB v1 '~' operator must not be emitted: %q", gotSQL)
				}
			})
		}
	})
}

func TestContextPropagatedTransactions(t *testing.T) {
	ctx := context.Background()

	t.Run("bridge.New(ad).Transaction propagates transaction via context and joins nested transactions", func(t *testing.T) {
		now := time.Date(2026, 11, 20, 18, 0, 0, 0, time.UTC)
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			switch call.Method {
			case "begin":
				return models.UUID{}, nil
			case "commit", "cancel":
				return nil, nil
			case "create":
				return map[string]any{
					"id":             models.NewRecordID("users", "u_tx_1"),
					"email":          "tx@example.com",
					"email_verified": false,
					"created_at":     models.CustomDateTime{Time: now},
					"updated_at":     models.CustomDateTime{Time: now},
				}, nil
			case "select":
				return map[string]any{
					"id":             models.NewRecordID("users", "u_tx_1"),
					"email":          "tx@example.com",
					"email_verified": false,
					"created_at":     models.CustomDateTime{Time: now},
					"updated_at":     models.CustomDateTime{Time: now},
				}, nil
			case "query":
				return mockQueryOK(map[string]any{
					"id": models.NewRecordID("users", "u_tx_1"),
				}), nil
			default:
				return nil, nil
			}
		})

		ad := surrealdb.New(db)
		st := bridge.New(ad)

		err := st.Transaction(ctx, func(txCtx context.Context) error {
			if err := st.Users().Create(txCtx, &user.User{
				ID:        "u_tx_1",
				Email:     "tx@example.com",
				CreatedAt: now,
				UpdatedAt: now,
			}); err != nil {
				return err
			}

			// Nested transaction via bridge must join the outer transaction
			return st.Transaction(txCtx, func(nestedCtx context.Context) error {
				u, err := st.Users().GetByID(nestedCtx, "u_tx_1")
				if err != nil {
					return err
				}
				u.EmailVerified = true
				return st.Users().Update(nestedCtx, u)
			})
		})
		if err != nil {
			t.Fatalf("st.Transaction failed: %v", err)
		}

		calls := mc.recordedCalls()
		var beginCount, commitCount, cancelCount int
		for _, c := range calls {
			switch c.Method {
			case "begin":
				beginCount++
			case "commit":
				commitCount++
			case "cancel":
				cancelCount++
			case "create", "select", "query":
				if c.Txn == nil {
					t.Errorf("expected RPC method %q inside bridge.Transaction to carry non-nil Txn, got nil", c.Method)
				}
			}
		}
		if beginCount != 1 || commitCount != 1 || cancelCount != 0 {
			t.Errorf("tx lifecycle counts = (begin=%d, commit=%d, cancel=%d), want (1, 1, 0)", beginCount, commitCount, cancelCount)
		}
	})

	t.Run("bridge.New(ad).Transaction cancels transaction on error", func(t *testing.T) {
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			if call.Method == "begin" {
				return models.UUID{}, nil
			}
			if call.Method == "create" {
				return map[string]any{"id": models.NewRecordID("users", "u_tx_2")}, nil
			}
			return nil, nil
		})

		ad := surrealdb.New(db)
		st := bridge.New(ad)

		boom := errors.New("simulated business error")
		err := st.Transaction(ctx, func(txCtx context.Context) error {
			_ = st.Users().Create(txCtx, &user.User{ID: "u_tx_2", Email: "fail@example.com"})
			return boom
		})
		if !errors.Is(err, boom) {
			t.Fatalf("expected error %v, got %v", boom, err)
		}

		calls := mc.recordedCalls()
		var beginCount, commitCount, cancelCount int
		for _, c := range calls {
			switch c.Method {
			case "begin":
				beginCount++
			case "commit":
				commitCount++
			case "cancel":
				cancelCount++
			}
		}
		if beginCount != 1 || commitCount != 0 || cancelCount != 1 {
			t.Errorf("rollback lifecycle counts = (begin=%d, commit=%d, cancel=%d), want (1, 0, 1)", beginCount, commitCount, cancelCount)
		}
	})
}

func TestConfigConnectAndOptions(t *testing.T) {
	ctx := context.Background()

	newHTTPRPCServer := func(t *testing.T, onSignIn func(params []any)) *httptest.Server {
		t.Helper()
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/health" {
				w.WriteHeader(http.StatusOK)
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read rpc body: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var req connection.RPCRequest
			if err := surrealcbor.Unmarshal(body, &req); err != nil {
				t.Errorf("unmarshal rpc request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			var resObj any
			switch req.Method {
			case "signin":
				if onSignIn != nil {
					onSignIn(req.Params)
				}
				resObj = "mock-jwt-token"
			default:
				resObj = nil
			}

			var rawRes *cbor.RawMessage
			if resObj != nil {
				b, _ := surrealcbor.Marshal(resObj)
				rm := cbor.RawMessage(b)
				rawRes = &rm
			}
			respBytes, _ := surrealcbor.Marshal(connection.RPCResponse[cbor.RawMessage]{
				ID:     req.ID,
				Result: rawRes,
			})
			w.Header().Set("Content-Type", "application/cbor")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(respBytes)
		}))
	}

	tests := []struct {
		name   string
		cfg    surrealdb.Config
		wantNS any
		wantDB any
		wantAC any
	}{
		{
			name: "default root sign-in omits NS and DB",
			cfg: surrealdb.Config{
				Namespace: "prod",
				Database:  "auth",
				Username:  "root",
				Password:  "secret",
			},
			wantNS: nil,
			wantDB: nil,
			wantAC: nil,
		},
		{
			name: "AuthLevelNamespace populates NS only",
			cfg: surrealdb.Config{
				Namespace: "prod",
				Database:  "auth",
				Username:  "ns_admin",
				Password:  "secret",
				AuthLevel: surrealdb.AuthLevelNamespace,
			},
			wantNS: "prod",
			wantDB: nil,
			wantAC: nil,
		},
		{
			name: "AuthLevelDatabase populates NS and DB",
			cfg: surrealdb.Config{
				Namespace: "prod",
				Database:  "auth",
				Username:  "db_admin",
				Password:  "secret",
				AuthLevel: surrealdb.AuthLevelDatabase,
			},
			wantNS: "prod",
			wantDB: "auth",
			wantAC: nil,
		},
		{
			name: "Access populates NS, DB, and AC",
			cfg: surrealdb.Config{
				Namespace:         "prod",
				Database:          "auth",
				Username:          "record_user",
				Password:          "secret",
				Access:            "account_access",
				Schemaless:        true,
				DisableReferences: true,
			},
			wantNS: "prod",
			wantDB: "auth",
			wantAC: "account_access",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var capturedAuth map[string]any
			srv := newHTTPRPCServer(t, func(params []any) {
				if len(params) > 0 {
					// Re-marshal/unmarshal to inspect exact wire map keys
					b, _ := surrealcbor.Marshal(params[0])
					_ = surrealcbor.Unmarshal(b, &capturedAuth)
				}
			})
			defer srv.Close()

			cfg := tt.cfg
			cfg.Endpoint = srv.URL
			ad, err := surrealdb.NewFromConfig(ctx, cfg)
			if err != nil {
				t.Fatalf("NewFromConfig: %v", err)
			}
			defer func() { _ = ad.Close(ctx) }()

			if capturedAuth["NS"] != tt.wantNS {
				t.Errorf("Auth[NS] = %#v, want %#v (full: %+v)", capturedAuth["NS"], tt.wantNS, capturedAuth)
			}
			if capturedAuth["DB"] != tt.wantDB {
				t.Errorf("Auth[DB] = %#v, want %#v (full: %+v)", capturedAuth["DB"], tt.wantDB, capturedAuth)
			}
			if capturedAuth["AC"] != tt.wantAC {
				t.Errorf("Auth[AC] = %#v, want %#v (full: %+v)", capturedAuth["AC"], tt.wantAC, capturedAuth)
			}

			if cfg.Schemaless && cfg.DisableReferences {
				_ = ad.RegisterSchema(ctx, newRichSurreal3Schema(t))
				stmts, err := ad.ExportSchema(ctx)
				if err != nil {
					t.Fatalf("ExportSchema: %v", err)
				}
				joined := strings.Join(stmts, "\n")
				if !strings.Contains(joined, "SCHEMALESS;") || strings.Contains(joined, "REFERENCE") {
					t.Errorf("expected Schemaless and DisableReferences wired from Config, got:\n%s", joined)
				}
			}
		})
	}
}

func TestAdversarialFixes(t *testing.T) {
	ctx := context.Background()

	t.Run("Create targeting models.Table unwraps 1-element CBOR array and rejects empty/colon/ptr-empty PKs", func(t *testing.T) {
		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			if call.Method != "create" {
				t.Fatalf("expected create RPC, got %q", call.Method)
			}
			// SurrealDB 3.0 returns a 1-element array when targeting models.Table, and a map on models.RecordID
			if _, isTable := call.Params[0].(models.Table); isTable {
				return []any{
					map[string]any{
						"id":           models.NewRecordID("auth_oauth_states", "auto_gen_1"),
						"provider":     "github",
						"redirect_uri": "https://app.example.com/auto",
					},
				}, nil
			}
			rec := call.Params[0].(models.RecordID)
			return map[string]any{
				"id":           rec,
				"provider":     "github",
				"redirect_uri": "https://app.example.com/ptr",
			}, nil
		})

		ad := surrealdb.New(db)
		_ = ad.RegisterSchema(ctx, newCustomPKSchema(t))

		emptyStr := ""
		emptyCases := []map[string]any{
			{"provider": "github", "redirectURI": "https://app.example.com/auto"},
			{"state": "auth_oauth_states:", "provider": "github", "redirectURI": "https://app.example.com/auto"},
			{"state": &emptyStr, "provider": "github", "redirectURI": "https://app.example.com/auto"},
		}
		for i, input := range emptyCases {
			got, err := ad.Create(ctx, "oauth_states", input)
			if err != nil {
				t.Fatalf("Create case %d failed: %v", i, err)
			}
			if got["state"] != "auto_gen_1" {
				t.Errorf("case %d: got state = %v, want auto_gen_1", i, got["state"])
			}
		}

		validPtr := "st_ptr_7"
		gotPtr, err := ad.Create(ctx, "oauth_states", map[string]any{
			"state":       &validPtr,
			"provider":    "github",
			"redirectURI": "https://app.example.com/ptr",
		})
		if err != nil {
			t.Fatalf("Create with *string PK: %v", err)
		}
		if gotPtr["state"] != "st_ptr_7" {
			t.Errorf("gotPtr state = %v, want st_ptr_7", gotPtr["state"])
		}

		calls := mc.recordedCalls()
		for i := 0; i < 3; i++ {
			if calls[i].Params[0] != models.Table("auth_oauth_states") {
				t.Errorf("call %d target = %#v, want models.Table(auth_oauth_states)", i, calls[i].Params[0])
			}
		}
		if !reflect.DeepEqual(calls[3].Params[0], models.NewRecordID("auth_oauth_states", "st_ptr_7")) {
			t.Errorf("call 3 target = %#v, want RecordID auth_oauth_states:st_ptr_7", calls[3].Params[0])
		}
	})

	t.Run("TypeInt64 and TypeFloat64 CBOR coercion in writes, WHERE, defaults, and int64 PK normalization", func(t *testing.T) {
		s := schema.New()
		counters := schema.NewModel("counters", "app_counters", "seq")
		_ = counters.AddField(schema.Field{Name: "seq", Type: schema.TypeInt64, Required: true})
		_ = counters.AddField(schema.Field{Name: "sign_count", Type: schema.TypeInt64, Required: true, Default: 0})
		_ = counters.AddField(schema.Field{Name: "score", Type: schema.TypeFloat64, Required: true, Default: 0})
		_ = counters.AddField(schema.Field{Name: "note", Type: schema.TypeString, Required: false})
		_ = s.AddModel(counters)

		db, mc := newMockDB(t, func(call recordedCall) (any, error) {
			if call.Method == "create" {
				return map[string]any{
					"id":         models.NewRecordID("app_counters", int64(99)),
					"sign_count": int64(42),
					"score":      float64(7),
				}, nil
			}
			return mockQueryOK([]map[string]any{}), nil
		})
		ad := surrealdb.New(db)
		if err := ad.RegisterSchema(ctx, s); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		// Check DDL float default keeps .0
		ddl, err := ad.ExportSchema(ctx)
		if err != nil {
			t.Fatalf("ExportSchema: %v", err)
		}
		joinedDDL := strings.Join(ddl, "\n")
		if !strings.Contains(joinedDDL, "DEFINE FIELD IF NOT EXISTS `score` ON TABLE app_counters TYPE float DEFAULT 0.0;") {
			t.Errorf("expected float default 0.0 in DDL, got:\n%s", joinedDDL)
		}

		// JSON roundtrip produces float64(42) for sign_count and int(7) for score
		created, err := ad.Create(ctx, "counters", map[string]any{
			"seq":        float64(99),
			"sign_count": float64(42),
			"score":      int(7),
		})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if seqVal, ok := created["seq"].(int64); !ok || seqVal != 99 {
			t.Errorf("expected int64 PK seq=99, got %T (%v)", created["seq"], created["seq"])
		}

		_, err = ad.FindMany(ctx, adapter.Query{
			Model: "counters",
			Where: []adapter.Condition{
				adapter.Eq("sign_count", float64(42)),
				adapter.Gt("score", json.Number("3.5")),
				{Field: "note", Operator: adapter.OpLike, Value: "%line1%"},
			},
		})
		if err != nil {
			t.Fatalf("FindMany: %v", err)
		}

		calls := mc.recordedCalls()
		createPayload := calls[0].Params[1].(map[string]any)
		if sc, ok := createPayload["sign_count"].(int64); !ok || sc != 42 {
			t.Errorf("payload[sign_count] = %T(%v), want int64(42)", createPayload["sign_count"], createPayload["sign_count"])
		}
		if score, ok := createPayload["score"].(float64); !ok || score != 7.0 {
			t.Errorf("payload[score] = %T(%v), want float64(7)", createPayload["score"], createPayload["score"])
		}

		findSQL, _ := calls[1].Params[0].(string)
		findVars := calls[1].Params[1].(map[string]any)
		if scWhere, ok := findVars["p_0"].(int64); !ok || scWhere != 42 {
			t.Errorf("WHERE p_0 (sign_count) = %T(%v), want int64(42)", findVars["p_0"], findVars["p_0"])
		}
		if scoreWhere, ok := findVars["p_1"].(float64); !ok || scoreWhere != 3.5 {
			t.Errorf("WHERE p_1 (score) = %T(%v), want float64(3.5)", findVars["p_1"], findVars["p_1"])
		}
		// Optional string field 'note' must wrap OpLike with NULL/NONE guard
		wantNullSafeLike := "(`note` != NULL AND `note` != NONE AND string::contains(`note`, $p_2))"
		if !strings.Contains(findSQL, wantNullSafeLike) {
			t.Errorf("expected null-safe OpLike %q in SQL %q", wantNullSafeLike, findSQL)
		}
	})

	t.Run("DDL deduplicates f.Unique against explicit single-column Unique index and skips single-column PK index", func(t *testing.T) {
		s := schema.New()
		m := schema.NewModel("tokens", "auth_tokens", "id")
		_ = m.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
		_ = m.AddField(schema.Field{Name: "token_hash", Type: schema.TypeString, Required: true, Unique: true})
		m.Indexes = append(m.Indexes,
			schema.Index{Name: "idx_explicit_token_hash", Fields: []string{"token_hash"}, Unique: true},
			schema.Index{Name: "idx_redundant_pk", Fields: []string{"id"}, Unique: true},
		)
		_ = s.AddModel(m)

		ad := surrealdb.New(nil)
		if err := ad.RegisterSchema(ctx, s); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}
		stmts, err := ad.ExportSchema(ctx)
		if err != nil {
			t.Fatalf("ExportSchema: %v", err)
		}
		joined := strings.Join(stmts, "\n")

		if strings.Contains(joined, "idx_auth_tokens_token_hash_unique") {
			t.Errorf("expected auto unique index skipped when explicit single-column unique index exists:\n%s", joined)
		}
		if !strings.Contains(joined, "DEFINE INDEX IF NOT EXISTS idx_explicit_token_hash ON TABLE auth_tokens FIELDS `token_hash` UNIQUE;") {
			t.Errorf("expected explicit unique index preserved:\n%s", joined)
		}
		if strings.Contains(joined, "idx_redundant_pk") {
			t.Errorf("expected single-column index on native PK 'id' to be skipped:\n%s", joined)
		}
	})

	t.Run("Count maps ErrNotFound from query error to 0 and txCtxKey is scoped per Adapter DB", func(t *testing.T) {
		db1, mc1 := newMockDB(t, func(call recordedCall) (any, error) {
			switch call.Method {
			case "begin":
				return models.UUID{}, nil
			case "commit":
				return nil, nil
			case "query":
				return []map[string]any{
					{"status": "ERR", "time": "2µs", "result": "Table not found"},
				}, nil
			default:
				return nil, nil
			}
		})
		db2, mc2 := newMockDB(t, func(call recordedCall) (any, error) {
			return mockQueryOK([]map[string]any{}), nil
		})

		ad1 := surrealdb.New(db1)
		ad2 := surrealdb.New(db2)

		n, err := ad1.Count(ctx, "missing_table", nil)
		if err != nil || n != 0 {
			t.Errorf("Count on missing table = (%d, %v), want (0, nil)", n, err)
		}

		err = ad1.Transaction(ctx, func(txCtx context.Context, _ adapter.Adapter) error {
			// Calling ad2 with ad1's txCtx must NOT attach ad1's transaction UUID to db2
			_, err := ad2.FindMany(txCtx, adapter.Query{Model: "other"})
			return err
		})
		if err != nil {
			t.Fatalf("cross-adapter Transaction test failed: %v", err)
		}

		_ = mc1
		calls2 := mc2.recordedCalls()
		if len(calls2) != 1 || calls2[0].Txn != nil {
			t.Errorf("expected ad2 call not to inherit ad1's Txn, got %+v", calls2)
		}
	})
}

func TestExportSchema_DialectDDLAndFullTextIndexes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	t.Run("emits schema DialectDDL, single gma_ft analyzer, single and multi-field BM25 indexes, hash fallback, and model DialectDDL", func(t *testing.T) {
		t.Parallel()

		s := schema.New()
		s.AddDialectDDL(schema.DialectSurrealDB, "DEFINE FUNCTION fn::gma_now() { RETURN time::now(); };")
		s.AddDialectDDL(schema.DialectPostgres, "CREATE EXTENSION IF NOT EXISTS pg_trgm;")

		articles := schema.NewModel("articles", "app_articles", "id")
		_ = articles.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
		_ = articles.AddField(schema.Field{Name: "title", DBName: "article_title", Type: schema.TypeString, Required: true})
		_ = articles.AddField(schema.Field{Name: "body", Type: schema.TypeString})
		_ = articles.AddField(schema.Field{Name: "slug", Type: schema.TypeString, Required: true})
		articles.Indexes = append(articles.Indexes,
			schema.Index{
				Name:   "ft_articles",
				Fields: []string{"title", "body"},
				Kind:   schema.IndexFullText,
			},
			schema.Index{
				Name:   "idx_articles_slug_hash",
				Fields: []string{"slug"},
				Kind:   schema.IndexHash,
			},
		)
		articles.AddDialectDDL(schema.DialectSurrealDB, "DEFINE EVENT IF NOT EXISTS article_created ON TABLE app_articles WHEN $event = 'CREATE' THEN {};")
		if err := s.AddModel(articles); err != nil {
			t.Fatalf("AddModel articles: %v", err)
		}

		notes := schema.NewModel("notes", "app_notes", "id")
		_ = notes.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
		_ = notes.AddField(schema.Field{Name: "content", Type: schema.TypeString, Required: true})
		notes.Indexes = append(notes.Indexes, schema.Index{
			Name:   "ft_notes_content",
			Fields: []string{"content"},
			Kind:   schema.IndexFullText,
		})
		if err := s.AddModel(notes); err != nil {
			t.Fatalf("AddModel notes: %v", err)
		}

		ad := surrealdb.New(nil)
		if err := ad.RegisterSchema(ctx, s); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		stmts, err := ad.ExportSchema(ctx)
		if err != nil {
			t.Fatalf("ExportSchema: %v", err)
		}

		if len(stmts) < 2 {
			t.Fatalf("unexpectedly short DDL: %v", stmts)
		}
		if stmts[0] != "DEFINE FUNCTION fn::gma_now() { RETURN time::now(); };" {
			t.Errorf("stmts[0] = %q, want schema-level SurrealDB DialectDDL first", stmts[0])
		}
		wantAnalyzer := "DEFINE ANALYZER IF NOT EXISTS gma_ft TOKENIZERS blank, class FILTERS lowercase, ascii;"
		if stmts[1] != wantAnalyzer {
			t.Errorf("stmts[1] = %q, want %q", stmts[1], wantAnalyzer)
		}

		analyzerCount := 0
		for _, stmt := range stmts {
			if stmt == wantAnalyzer {
				analyzerCount++
			}
			if strings.Contains(stmt, "pg_trgm") {
				t.Errorf("unexpected non-surrealdb DialectDDL emitted: %q", stmt)
			}
		}
		if analyzerCount != 1 {
			t.Errorf("gma_ft analyzer emitted %d times, want 1", analyzerCount)
		}

		joined := strings.Join(stmts, "\n")
		wantSubstrings := []string{
			"DEFINE INDEX IF NOT EXISTS ft_articles_article_title ON TABLE app_articles FIELDS `article_title` FULLTEXT ANALYZER gma_ft BM25;",
			"DEFINE INDEX IF NOT EXISTS ft_articles_body ON TABLE app_articles FIELDS `body` FULLTEXT ANALYZER gma_ft BM25;",
			"DEFINE INDEX IF NOT EXISTS idx_articles_slug_hash ON TABLE app_articles FIELDS `slug`;",
			"DEFINE EVENT IF NOT EXISTS article_created ON TABLE app_articles WHEN $event = 'CREATE' THEN {};",
			"DEFINE INDEX IF NOT EXISTS ft_notes_content ON TABLE app_notes FIELDS `content` FULLTEXT ANALYZER gma_ft BM25;",
		}
		for _, want := range wantSubstrings {
			if !strings.Contains(joined, want) {
				t.Errorf("missing expected statement %q in DDL:\n%s", want, joined)
			}
		}

		// Model DialectDDL must appear after that model's indexes and before the next model's table.
		idxPos := strings.Index(joined, "idx_articles_slug_hash")
		eventPos := strings.Index(joined, "DEFINE EVENT IF NOT EXISTS article_created")
		notesTablePos := strings.Index(joined, "DEFINE TABLE IF NOT EXISTS app_notes")
		if !(idxPos < eventPos && eventPos < notesTablePos) {
			t.Errorf("expected article DialectDDL between articles indexes and app_notes table:\n%s", joined)
		}
	})

	t.Run("omits gma_ft analyzer when no model declares IndexFullText", func(t *testing.T) {
		t.Parallel()

		s := schema.New()
		m := schema.NewModel("items", "items", "id")
		_ = m.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
		_ = m.AddField(schema.Field{Name: "name", Type: schema.TypeString, Required: true})
		_ = s.AddModel(m)

		ad := surrealdb.New(nil)
		if err := ad.RegisterSchema(ctx, s); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}

		stmts, err := ad.ExportSchema(ctx)
		if err != nil {
			t.Fatalf("ExportSchema: %v", err)
		}
		for _, stmt := range stmts {
			if strings.Contains(stmt, "DEFINE ANALYZER") {
				t.Errorf("unexpected DEFINE ANALYZER when no IndexFullText exists: %q", stmt)
			}
		}
	})

	t.Run("excludes PK from IndexFullText analyzer/DDL and skips empty-field BTree index", func(t *testing.T) {
		t.Parallel()

		s := schema.New()
		m := schema.NewModel("pk_only", "pk_only", "id")
		_ = m.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
		_ = m.AddField(schema.Field{Name: "title", Type: schema.TypeString, Required: true})
		m.Indexes = append(m.Indexes,
			schema.Index{Name: "ft_pk_only", Fields: []string{"id"}, Kind: schema.IndexFullText},
			schema.Index{Name: "idx_empty_btree", Fields: []string{}, Kind: schema.IndexBTree},
		)
		_ = s.AddModel(m)

		ad := surrealdb.New(nil)
		if err := ad.RegisterSchema(ctx, s); err != nil {
			t.Fatalf("RegisterSchema: %v", err)
		}
		stmts, err := ad.ExportSchema(ctx)
		if err != nil {
			t.Fatalf("ExportSchema: %v", err)
		}
		joined := strings.Join(stmts, "\n")
		if strings.Contains(joined, "DEFINE ANALYZER") {
			t.Errorf("expected no DEFINE ANALYZER when only PK is in IndexFullText:\n%s", joined)
		}
		if strings.Contains(joined, "ft_pk_only") || strings.Contains(joined, "idx_empty_btree") {
			t.Errorf("expected PK-only fulltext and empty-field btree indexes to be skipped:\n%s", joined)
		}

		// Multi-field fulltext containing PK + non-PK should only emit index for non-PK field.
		s2 := schema.New()
		m2 := schema.NewModel("mixed", "mixed", "id")
		_ = m2.AddField(schema.Field{Name: "id", Type: schema.TypeString, Required: true})
		_ = m2.AddField(schema.Field{Name: "title", Type: schema.TypeString, Required: true})
		m2.Indexes = append(m2.Indexes, schema.Index{
			Name:   "ft_mixed",
			Fields: []string{"id", "title"},
			Kind:   schema.IndexFullText,
		})
		_ = s2.AddModel(m2)

		ad2 := surrealdb.New(nil)
		if err := ad2.RegisterSchema(ctx, s2); err != nil {
			t.Fatalf("RegisterSchema s2: %v", err)
		}
		stmts2, err := ad2.ExportSchema(ctx)
		if err != nil {
			t.Fatalf("ExportSchema s2: %v", err)
		}
		joined2 := strings.Join(stmts2, "\n")
		if strings.Contains(joined2, "FIELDS `id` FULLTEXT") {
			t.Errorf("expected PK 'id' excluded from multi-field IndexFullText DDL:\n%s", joined2)
		}
		if !strings.Contains(joined2, "FIELDS `title` FULLTEXT ANALYZER gma_ft BM25;") {
			t.Errorf("expected non-PK field emitted in multi-field IndexFullText DDL:\n%s", joined2)
		}
	})
}
