package db_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/J466Y/WhiteTower/internal/platform/config"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/db/dbtest"
)

var discard = slog.New(slog.DiscardHandler)

func migrations(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// Two replicas migrate an empty database at once, as their init containers
// would: one applies every migration while the other waits, then finds
// nothing left to do (plan P1-01, step 4).
func TestConcurrentMigrationsApplyOnce(t *testing.T) {
	ctx := context.Background()
	d := dbtest.Empty(t)
	logs := []*bytes.Buffer{{}, {}}
	errs := make(chan error, len(logs))
	for _, buf := range logs {
		go func() { errs <- db.Migrate(ctx, d.Config.Migration, slog.New(slog.NewJSONHandler(buf, nil))) }()
	}
	for range logs {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}

	var applied []float64
	for _, buf := range logs {
		for line := range strings.Lines(buf.String()) {
			var r struct {
				Msg     string  `json:"msg"`
				Applied float64 `json:"applied"`
			}
			if json.Unmarshal([]byte(line), &r) == nil && r.Msg == "the database schema is current" {
				applied = append(applied, r.Applied)
			}
		}
	}
	want := float64(migrations(t))
	if len(applied) != 2 || applied[0]+applied[1] != want || (applied[0] != 0 && applied[1] != 0) {
		t.Fatalf("migrations applied by each run: %v, want %v by one and 0 by the other", applied, want)
	}
	var rows int
	if err := d.Superuser(t).QueryRow(ctx, "SELECT count(*) FROM goose_db_version WHERE version_id > 0").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != migrations(t) {
		t.Fatalf("%d migrations recorded, want %d", rows, migrations(t))
	}
	if err := d.Open(t).CheckSchema(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestCheckSchema(t *testing.T) {
	ctx := context.Background()
	d := dbtest.Empty(t)
	pool := d.Open(t)
	if err := pool.CheckSchema(ctx); !errors.Is(err, db.ErrSchemaBehind) {
		t.Fatalf("before any migration: %v, want ErrSchemaBehind", err)
	}
	if err := db.Migrate(ctx, d.Config.Migration, discard); err != nil {
		t.Fatal(err)
	}
	if err := pool.CheckSchema(ctx); err != nil {
		t.Fatalf("after migrating: %v", err)
	}
	// A newer release migrated the database further.
	if _, err := d.Superuser(t).Exec(ctx, "INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, true)",
		db.ExpectedVersion()+1); err != nil {
		t.Fatal(err)
	}
	if err := pool.CheckSchema(ctx); !errors.Is(err, db.ErrSchemaAhead) {
		t.Fatalf("on a newer schema: %v, want ErrSchemaAhead", err)
	}
}

// Migration 00009 gives the tokens of the CLI's exchange created before it,
// the only tokens named wtctl that last 12 hours, a hash of no sign-in
// configuration, which the server refuses, and leaves every other token
// without one: those that people and service accounts create last whole
// days, a person's token named wtctl among them (plan P1-03; ST-14).
func TestMigration00009MarksTheCLIsTokensOfBefore(t *testing.T) {
	ctx := context.Background()
	d := dbtest.Empty(t)
	cc, err := pgx.ParseConfig(d.Config.Migration.URL)
	if err != nil {
		t.Fatal(err)
	}
	password, err := os.ReadFile(d.Config.Migration.PasswordFile)
	if err != nil {
		t.Fatal(err)
	}
	cc.Password = strings.TrimRight(string(password), "\r\n")
	provider, err := goose.NewProvider(goose.DialectPostgres, stdlib.OpenDB(*cc), os.DirFS("migrations"), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	if _, err := provider.UpTo(ctx, 8); err != nil {
		t.Fatal(err)
	}

	conn := d.Superuser(t)
	var principal string
	if err := conn.QueryRow(ctx, `INSERT INTO whitetower.principals (id, kind, issuer, subject, display_name)
		VALUES (gen_random_uuid(), 'human', 'https://idp.example.com', 'usr-before', 'Bo Before') RETURNING id::text`).Scan(&principal); err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)
	tokens := []struct {
		what     string
		name     string
		lifetime time.Duration
		marked   bool
		id       string
	}{
		{what: "a token of the CLI's exchange", name: "wtctl", lifetime: 12 * time.Hour, marked: true},
		{what: "a person's token named wtctl", name: "wtctl", lifetime: 24 * time.Hour},
		{what: "a token of 12 hours named otherwise, which no code creates", name: "ci", lifetime: 12 * time.Hour},
		{what: "a person's token", name: "ci", lifetime: 30 * 24 * time.Hour},
	}
	for i := range tokens {
		tt := &tokens[i]
		if err := conn.QueryRow(ctx, `INSERT INTO whitetower.api_tokens
			(id, principal_id, name, token_prefix, token_hash, scopes, created_by, created_at, expires_at)
			VALUES (gen_random_uuid(), $1, $2, 'wt_pat_before', sha256($3), '{identity.me.read}', $1, $4, $5) RETURNING id::text`,
			principal, tt.name, []byte(tt.what), created, created.Add(tt.lifetime)).Scan(&tt.id); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := provider.Up(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tt := range tokens {
		var hash []byte
		if err := conn.QueryRow(ctx, "SELECT sign_in_configuration_sha256 FROM whitetower.api_tokens WHERE id = $1", tt.id).Scan(&hash); err != nil {
			t.Fatal(err)
		}
		switch {
		case tt.marked && !bytes.Equal(hash, make([]byte, 32)):
			t.Errorf("%s: %x, want 32 zero bytes", tt.what, hash)
		case !tt.marked && hash != nil:
			t.Errorf("%s: %x, want none", tt.what, hash)
		}
	}
}

// Migration 00016 starts the job that keeps when enabled tooling was last
// used at the newest leaf of the audit log: nothing was enabled before it,
// so the job's first run reads no leaf from before it (plan P1-16, pull
// request 2). A database whose log is empty starts at -1.
func TestMigration00016StartsTheLastUseJobAtTheNewestLeaf(t *testing.T) {
	ctx := context.Background()
	d := dbtest.Empty(t)
	cc, err := pgx.ParseConfig(d.Config.Migration.URL)
	if err != nil {
		t.Fatal(err)
	}
	password, err := os.ReadFile(d.Config.Migration.PasswordFile)
	if err != nil {
		t.Fatal(err)
	}
	cc.Password = strings.TrimRight(string(password), "\r\n")
	provider, err := goose.NewProvider(goose.DialectPostgres, stdlib.OpenDB(*cc), os.DirFS("migrations"), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	if _, err := provider.UpTo(ctx, 15); err != nil {
		t.Fatal(err)
	}
	conn := d.Superuser(t)
	if _, err := conn.Exec(ctx, `INSERT INTO whitetower.audit_leaves (leaf_index, audit_id, ingested_at, leaf_hash)
		SELECT g, gen_random_uuid(), now(), sha256(convert_to(g::text, 'UTF8')) FROM generate_series(0, 41) AS g`); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Up(ctx); err != nil {
		t.Fatal(err)
	}
	var position int64
	if err := conn.QueryRow(ctx, `SELECT read_up_to FROM whitetower.job_state WHERE name = 'tooling-last-used'`).Scan(&position); err != nil {
		t.Fatal(err)
	}
	if position != 41 {
		t.Fatalf("the job starts after leaf %d, want 41", position)
	}

	empty := dbtest.New(t).Superuser(t)
	if err := empty.QueryRow(ctx, `SELECT read_up_to FROM whitetower.job_state WHERE name = 'tooling-last-used'`).Scan(&position); err != nil {
		t.Fatal(err)
	}
	if position != -1 {
		t.Fatalf("on an empty log, the job starts after leaf %d, want -1", position)
	}
}

// Migration 00017 gives each inbox item written before it the agent that it
// is about: the agent itself, or the agent of its review, its ownership
// transfer, its request to enable tooling or its own tool of the catalog. An
// item about an entry of the catalog that belongs to no agent has none (plan
// P1-04, pull request 7).
func TestMigration00017GivesEachInboxItemItsAgent(t *testing.T) {
	ctx := context.Background()
	d := dbtest.Empty(t)
	cc, err := pgx.ParseConfig(d.Config.Migration.URL)
	if err != nil {
		t.Fatal(err)
	}
	password, err := os.ReadFile(d.Config.Migration.PasswordFile)
	if err != nil {
		t.Fatal(err)
	}
	cc.Password = strings.TrimRight(string(password), "\r\n")
	provider, err := goose.NewProvider(goose.DialectPostgres, stdlib.OpenDB(*cc), os.DirFS("migrations"), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	if _, err := provider.UpTo(ctx, 16); err != nil {
		t.Fatal(err)
	}
	conn := d.Superuser(t)
	const (
		olivia   = "00000000-0000-7000-8000-000000000001"
		otto     = "00000000-0000-7000-8000-000000000002"
		agent    = "00000000-0000-7000-8000-000000000020"
		review   = "00000000-0000-7000-8000-000000000030"
		transfer = "00000000-0000-7000-8000-000000000040"
		request  = "00000000-0000-7000-8000-000000000050"
		ownTool  = "00000000-0000-7000-8000-000000000060"
		model    = "00000000-0000-7000-8000-000000000070"
	)
	for _, stmt := range []string{
		`INSERT INTO whitetower.principals (id, kind, issuer, subject, display_name) VALUES
		   ('` + olivia + `', 'human', 'https://idp.example.com', 'olivia', 'Olivia Owner'),
		   ('` + otto + `', 'human', 'https://idp.example.com', 'otto', 'Otto Owner')`,
		`INSERT INTO whitetower.use_cases (id, title, description, business_justification, created_by) VALUES
		   ('00000000-0000-7000-8000-000000000010', 'Invoice triage', 'Sorts invoices', 'Saves time', '` + olivia + `')`,
		`INSERT INTO whitetower.agents (id, slug, name, description, kind, risk_tier, use_case_id, created_by) VALUES
		   ('` + agent + `', 'invoice-triage', 'Invoice triage', 'Sorts invoices', 'in_house', 'high',
		    '00000000-0000-7000-8000-000000000010', '` + olivia + `')`,
		`INSERT INTO whitetower.reviews (id, agent_id, due_at, grace_ends_at, signoff_required) VALUES
		   ('` + review + `', '` + agent + `', now(), now(), false)`,
		`INSERT INTO whitetower.ownership_transfers (id, agent_id, from_principal_id, to_principal_id, requested_by) VALUES
		   ('` + transfer + `', '` + agent + `', '` + olivia + `', '` + otto + `', '` + olivia + `')`,
		`INSERT INTO whitetower.catalog_tools (id, key, kind, name, agent_id, first_agent_id, first_seen_at, last_seen_at) VALUES
		   ('` + ownTool + `', 'agent/lookup', 'function', 'lookup', '` + agent + `', '` + agent + `', now(), now())`,
		`INSERT INTO whitetower.catalog_models (id, key, provider, endpoint, name, first_agent_id, first_seen_at, last_seen_at) VALUES
		   ('` + model + `', 'openai/gpt-5', 'openai', 'https://api.openai.com', 'gpt-5', '` + agent + `', now(), now())`,
		`INSERT INTO whitetower.tooling_requests (id, agent_id, model_id, reason, requested_by, requested_at, status) VALUES
		   ('` + request + `', '` + agent + `', '` + model + `', 'Triage needs it.', '` + olivia + `', now(), 'pending')`,
		`INSERT INTO whitetower.inbox_items (id, principal_id, role, kind, subject_type, subject_id) VALUES
		   (gen_random_uuid(), NULL, 'advisory', 'use_case_validation', 'agent', '` + agent + `'),
		   (gen_random_uuid(), NULL, 'advisory', 'review_signoff', 'review', '` + review + `'),
		   (gen_random_uuid(), '` + otto + `', NULL, 'ownership_transfer', 'ownership_transfer', '` + transfer + `'),
		   (gen_random_uuid(), NULL, 'advisory', 'tooling_request', 'tooling_request', '` + request + `'),
		   (gen_random_uuid(), NULL, 'advisory', 'catalog_review', 'catalog_tool', '` + ownTool + `'),
		   (gen_random_uuid(), NULL, 'advisory', 'catalog_review', 'catalog_model', '` + model + `')`,
	} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := provider.Up(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := conn.Query(ctx, `SELECT subject_type, coalesce(agent_id::text, '') FROM whitetower.inbox_items ORDER BY subject_type`)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for rows.Next() {
		var subject, agentID string
		if err := rows.Scan(&subject, &agentID); err != nil {
			t.Fatal(err)
		}
		got[subject] = agentID
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"agent": agent, "review": agent, "ownership_transfer": agent, "tooling_request": agent, "catalog_tool": agent,
		"catalog_model": "",
	}
	if len(got) != len(want) {
		t.Fatalf("got the items %v, want %v", got, want)
	}
	for subject, agentID := range want {
		if got[subject] != agentID {
			t.Errorf("the item about a %s has the agent %q, want %q", subject, got[subject], agentID)
		}
	}
}

// The runtime role cannot change the schema, so a compromised server cannot
// drop the append-only triggers or rewrite the schema's history (threat
// model, T-54 and DC-3).
func TestTheRuntimeRoleCannotChangeTheSchema(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t).Open(t)
	for _, stmt := range []string{
		"DROP TRIGGER audit_events_append_only ON whitetower.audit_events",
		"ALTER TABLE whitetower.audit_events DISABLE TRIGGER audit_events_append_only",
		"CREATE TABLE whitetower.backdoor (id int)",
		"CREATE TABLE public.backdoor (id int)",
		"DELETE FROM goose_db_version",
		"UPDATE goose_db_version SET version_id = 0",
	} {
		_, err := pool.Exec(ctx, stmt)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Errorf("%s: %v, want insufficient_privilege", stmt, err)
		}
	}

	// Nor can it migrate a database.
	d := dbtest.Empty(t)
	runtimeAsMigration := config.Migration{URL: d.Config.URL, PasswordFile: d.Config.PasswordFile}
	if err := db.Migrate(ctx, runtimeAsMigration, discard); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("the runtime role migrating a database: %v, want permission denied", err)
	}
}

// PGPASSWORD and the like are ignored: the password comes from the file the
// configuration names (requirement OPS-04).
func TestThePasswordComesOnlyFromItsFile(t *testing.T) {
	ctx := context.Background()
	d := dbtest.New(t)
	password, err := os.ReadFile(d.Config.PasswordFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PGPASSWORD", strings.TrimSpace(string(password)))
	cfg := d.Config
	cfg.PasswordFile = ""
	pool, err := db.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err == nil {
		t.Fatal("connected with PGPASSWORD")
	}
	if err := d.Open(t).Ping(ctx); err != nil {
		t.Fatalf("with the password file: %v", err)
	}
}

// The invariants the database itself enforces (plan P0-02, step 7), checked
// on the schema as whitetower migrate applies it.
func TestSchemaChecks(t *testing.T) {
	script, err := os.ReadFile("../../../hack/db/schema_checks.sql")
	if err != nil {
		t.Fatal(err)
	}
	var sql strings.Builder
	for line := range strings.Lines(string(script)) {
		if !strings.HasPrefix(strings.TrimSpace(line), `\`) { // psql meta-commands
			sql.WriteString(line)
		}
	}
	conn := dbtest.New(t).Superuser(t)
	if _, err := conn.Exec(context.Background(), sql.String()); err != nil {
		t.Fatal(err)
	}
}

func jobExists(t *testing.T, pool *db.DB, name string) bool {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), "SELECT count(*) FROM whitetower.job_state WHERE name = $1", name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

func insertJob(ctx context.Context, tx *db.Tx, name string) error {
	_, err := tx.Exec(ctx, "INSERT INTO whitetower.job_state (name) VALUES ($1)", name)
	return err
}

func TestInTx(t *testing.T) {
	pool := dbtest.New(t).Open(t)

	t.Run("commits, then runs the hooks in order", func(t *testing.T) {
		var calls []string
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		err := pool.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
			tx.BeforeCommit(func(context.Context) error { calls = append(calls, "before"); return nil })
			tx.AfterCommit(func(ctx context.Context) {
				cancel() // the caller goes away: the hook's context lives on
				calls = append(calls, "after:"+errString(ctx.Err()))
			})
			return insertJob(ctx, tx, "committed")
		})
		if err != nil {
			t.Fatal(err)
		}
		if !jobExists(t, pool, "committed") || strings.Join(calls, ",") != "before,after:<nil>" {
			t.Fatalf("committed %v, hooks %v", jobExists(t, pool, "committed"), calls)
		}
	})

	for _, tt := range []struct {
		name string
		fn   func(ctx context.Context, tx *db.Tx) error
	}{
		{"an error rolls back", func(ctx context.Context, tx *db.Tx) error {
			if err := insertJob(ctx, tx, "fn failed"); err != nil {
				return err
			}
			return errors.New("domain error")
		}},
		{"a failing BeforeCommit hook rolls back", func(ctx context.Context, tx *db.Tx) error {
			tx.BeforeCommit(func(context.Context) error { return errors.New("audit write failed") })
			return insertJob(ctx, tx, "hook failed")
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			afterCommit := false
			err := pool.InTx(context.Background(), func(ctx context.Context, tx *db.Tx) error {
				tx.AfterCommit(func(context.Context) { afterCommit = true })
				return tt.fn(ctx, tx)
			})
			if err == nil || jobExists(t, pool, "fn failed") || jobExists(t, pool, "hook failed") || afterCommit {
				t.Fatalf("error %v, AfterCommit ran %v: want the transaction rolled back", err, afterCommit)
			}
		})
	}

	t.Run("a panic rolls back and goes on", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Error("the panic was swallowed")
			}
			if jobExists(t, pool, "panicked") {
				t.Error("the transaction committed")
			}
		}()
		_ = pool.InTx(context.Background(), func(ctx context.Context, tx *db.Tx) error {
			if err := insertJob(ctx, tx, "panicked"); err != nil {
				return err
			}
			panic("boom")
		})
	})

	t.Run("a serialization failure runs the transaction again", func(t *testing.T) {
		attempts, afterCommits := 0, 0
		err := pool.InTx(context.Background(), func(ctx context.Context, tx *db.Tx) error {
			attempts++
			tx.AfterCommit(func(context.Context) { afterCommits++ })
			if err := insertJob(ctx, tx, "retried"); err != nil {
				return err
			}
			if attempts == 1 {
				return &pgconn.PgError{Code: "40001", Message: "could not serialize access"}
			}
			return nil
		})
		if err != nil || attempts != 2 || afterCommits != 1 || !jobExists(t, pool, "retried") {
			t.Fatalf("error %v after %d attempts, %d AfterCommit runs", err, attempts, afterCommits)
		}
	})

	t.Run("other errors are not retried", func(t *testing.T) {
		attempts := 0
		err := pool.InTx(context.Background(), func(ctx context.Context, tx *db.Tx) error {
			attempts++
			return insertJob(ctx, tx, "committed") // duplicate key
		})
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23505" || attempts != 1 {
			t.Fatalf("error %v after %d attempts", err, attempts)
		}
	})
}

func errString(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

// sqlc's generated code takes a DB or a Tx alike.
var _ = []interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}{(*db.DB)(nil), (*db.Tx)(nil)}

// A session outside the pool is the runtime role's, is named after its
// purpose, and ends once it has run nothing for its idle time: a replica cut
// off from the database holds no lock for longer.
func TestConnect(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	conn, err := d.OpenReplica(t, "replica-a").Connect(ctx, "jobs", 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(ctx) })
	var role, name, idle string
	if err := conn.QueryRow(ctx,
		"SELECT current_user, current_setting('application_name'), current_setting('idle_session_timeout')",
	).Scan(&role, &name, &idle); err != nil {
		t.Fatal(err)
	}
	if role != dbtest.RuntimeRole || name != "replica-a jobs" || idle != "500ms" {
		t.Fatalf("role %q, application_name %q, idle_session_timeout %q", role, name, idle)
	}
	time.Sleep(1500 * time.Millisecond)
	if err := conn.Ping(ctx); err == nil {
		t.Fatal("the idle session is still open")
	}
}
