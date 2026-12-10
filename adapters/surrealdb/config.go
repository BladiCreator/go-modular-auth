package surrealdb

import (
	"context"
	"fmt"
	"time"

	surreal "github.com/surrealdb/surrealdb.go"
)

// AuthLevel specifies the SurrealDB privilege scope used during Username/Password SignIn.
type AuthLevel string

const (
	// AuthLevelRoot authenticates a root-level user (default when empty).
	AuthLevelRoot AuthLevel = "root"
	// AuthLevelNamespace authenticates a namespace-level user using Config.Namespace.
	AuthLevelNamespace AuthLevel = "namespace"
	// AuthLevelDatabase authenticates a database-level user using Config.Namespace and Config.Database.
	AuthLevelDatabase AuthLevel = "database"
)

// Config specifies connection and authentication parameters for SurrealDB.
type Config struct {
	// Endpoint is the SurrealDB connection URL (e.g., "ws://localhost:8000/rpc", "http://localhost:8000").
	Endpoint string
	// Namespace is the target SurrealDB namespace.
	Namespace string
	// Database is the target SurrealDB database.
	Database string
	// Username for root, namespace, database, or record access user.
	Username string
	// Password for root, namespace, database, or record access user.
	Password string
	// AuthLevel controls whether Username/Password authenticates at root (default),
	// namespace, or database level. Root authentication omits NS and DB in SignIn.
	AuthLevel AuthLevel
	// Access specifies an optional SurrealDB v3 record access method (AC).
	// When set, SignIn populates Namespace, Database, and Access.
	Access string
	// Token is an optional JWT authentication token.
	Token string
	// Timeout specifies network timeout for initial connection.
	Timeout time.Duration
	// Schemaless opts out of SCHEMAFULL table definitions when true, emitting
	// DEFINE TABLE ... SCHEMALESS instead of the SurrealDB 3.0 default SCHEMAFULL.
	Schemaless bool
	// DisableReferences omits SurrealDB 3.0 REFERENCE ON DELETE clauses on record<table>
	// foreign-key fields when true, for compatibility with older SurrealDB servers.
	DisableReferences bool
}

// Option configures an Adapter at construction time.
type Option func(*Adapter)

// WithSchemaless configures whether ExportSchema and Migrate emit SCHEMALESS
// instead of SCHEMAFULL table definitions.
func WithSchemaless(schemaless bool) Option {
	return func(a *Adapter) {
		a.schemaless = schemaless
	}
}

// WithDisableReferences configures whether ExportSchema and Migrate omit
// SurrealDB 3.0 REFERENCE ON DELETE clauses on foreign-key record fields.
func WithDisableReferences(disable bool) Option {
	return func(a *Adapter) {
		a.disableReferences = disable
	}
}

// Connect creates and authenticates a *surreal.DB client based on the Config.
func (c Config) Connect(ctx context.Context) (*surreal.DB, error) {
	if c.Endpoint == "" {
		return nil, fmt.Errorf("surrealdb: endpoint cannot be empty")
	}

	connCtx := ctx
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		connCtx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}

	db, err := surreal.FromEndpointURLString(connCtx, c.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("surrealdb: failed to connect to %s: %w", c.Endpoint, err)
	}

	if c.Namespace != "" && c.Database != "" {
		if err := db.Use(connCtx, c.Namespace, c.Database); err != nil {
			_ = db.Close(connCtx)
			return nil, fmt.Errorf("surrealdb: failed to use ns %q db %q: %w", c.Namespace, c.Database, err)
		}
	}

	if c.Token != "" {
		if err := db.Authenticate(connCtx, c.Token); err != nil {
			_ = db.Close(connCtx)
			return nil, fmt.Errorf("surrealdb: failed to authenticate with token: %w", err)
		}
	} else if c.Username != "" {
		if _, err := db.SignIn(connCtx, c.buildAuth()); err != nil {
			_ = db.Close(connCtx)
			return nil, fmt.Errorf("surrealdb: failed to sign in as %q: %w", c.Username, err)
		}
	}

	return db, nil
}

func (c Config) buildAuth() surreal.Auth {
	auth := surreal.Auth{
		Username: c.Username,
		Password: c.Password,
	}
	switch {
	case c.Access != "":
		auth.Namespace = c.Namespace
		auth.Database = c.Database
		auth.Access = c.Access
	case c.AuthLevel == AuthLevelDatabase:
		auth.Namespace = c.Namespace
		auth.Database = c.Database
	case c.AuthLevel == AuthLevelNamespace:
		auth.Namespace = c.Namespace
	}
	return auth
}
