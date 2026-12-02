package catalog_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/J466Y/WhiteTower/internal/catalog"
)

// rules sets the deployment's redaction rules, as an administrator does.
func (f *fixture) rules(t *testing.T, value string) {
	t.Helper()
	if err := f.exec(t, `UPDATE whitetower.settings SET value = $1, version = version + 1 WHERE key = 'catalog.redaction_rules'`, value); err != nil {
		t.Fatal(err)
	}
}

// databaseText returns the text of every row of every table of the core's
// schema, so that a test can look for what must never be stored.
func (f *fixture) databaseText(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	rows, err := f.pool.Query(ctx, `SELECT table_name FROM information_schema.tables
		WHERE table_schema = 'whitetower' AND table_type = 'BASE TABLE' ORDER BY table_name`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	rows.Close()
	if len(tables) == 0 {
		t.Fatal("no tables")
	}
	var b strings.Builder
	for _, table := range tables {
		var text *string
		if err := f.pool.QueryRow(ctx, `SELECT string_agg(t::text, ' ') FROM whitetower.`+table+` t`).Scan(&text); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if text != nil {
			b.WriteString(*text)
		}
	}
	// The canonical bytes of events and definitions, which bytea columns
	// show in hexadecimal above.
	for _, table := range []string{"audit_events", "catalog_tool_definitions"} {
		var text *string
		if err := f.pool.QueryRow(ctx, `SELECT string_agg(convert_from(canonical, 'UTF8'), ' ') FROM whitetower.`+table).Scan(&text); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if text != nil {
			b.WriteString(*text)
		}
	}
	return b.String()
}

// canaryReport holds canary secrets wherever a report can carry one: in a
// URL's user information, query and fragment, in the path segment that a
// deployment prefix names, in command-line arguments that EP-14 redacts and
// that a deployment flag names, in a URL of a command line, in a model's
// endpoint, and in display forms.
func canaryReport() catalog.Report {
	return catalog.Report{
		Servers: []catalog.ReportedServer{
			{
				Reference: "https://user:CANARY-userinfo@mcp.example.net/s/CANARY-prefixed/mcp?token=CANARY-query#CANARY-fragment",
				Transport: "http", Origin: "agent", Display: "CANARY-display-remote",
			},
			{
				Reference: `stdio:["npx","-y","@acme/server","--token","CANARY-token","--pat=CANARY-flag","API_KEY=CANARY-named","Authorization: Bearer CANARY-header","https://u:CANARY-arg-userinfo@mcp.example.net/s/CANARY-arg-prefixed/x"]`,
				Transport: "stdio", Origin: "agent", Display: "npx CANARY-display-local",
			},
		},
		Tools: []catalog.ReportedTool{
			{Kind: "mcp", Origin: "agent", Server: new(0), Name: "create_issue", Definition: sha("definition A")},
			{Kind: "mcp", Origin: "agent", Server: new(1), Name: "read_file"},
		},
		Models: []catalog.ReportedModel{
			{Provider: "openai", Endpoint: "https://gateway.example.net/k/CANARY-endpoint/v1", Name: "gpt-4o"},
		},
	}
}

// Security test ST-75: canary secrets placed in a report, where EP-14 and the deployment's rules redact them, never reach the database, an event or a log
func TestCanarySecretsInAReportNeverReachTheDatabaseAnEventOrALog(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.rules(t, `{"url_prefixes": ["https://mcp.example.net/s/", "https://gateway.example.net/k/"], "flags": ["pat"]}`)
	f.record(t, f.agent, canaryReport())

	if text := f.databaseText(t); strings.Contains(text, "CANARY") {
		i := strings.Index(text, "CANARY")
		t.Fatalf("a canary reached the database: ...%s...", text[max(0, i-80):min(len(text), i+40)])
	}
	if logs := f.logs.String(); strings.Contains(logs, "CANARY") {
		t.Fatalf("a canary reached a log: %s", logs)
	}
	// What the catalog holds is what the rules leave of the report.
	servers, _, err := f.cat.ListServers(ctx, catalog.ServerFilter{}, "", 10)
	if err != nil || len(servers) != 2 {
		t.Fatalf("servers %+v %v", servers, err)
	}
	refs := map[string]string{}
	for _, s := range servers {
		refs[s.Reference] = s.DisplayForm
	}
	local := `stdio:["npx","-y","@acme/server","--token","<redacted>","--pat=<redacted>","API_KEY=<redacted>","Authorization: <redacted>","https://mcp.example.net/s/<redacted>/x"]`
	for ref, display := range map[string]string{
		"https://mcp.example.net/s/<redacted>/mcp": "https://mcp.example.net/s/<redacted>/mcp",
		local: `npx -y @acme/server --token <redacted> --pat=<redacted> API_KEY=<redacted> Authorization: <redacted> https://mcp.example.net/s/<redacted>/x`,
	} {
		if got, ok := refs[ref]; !ok || got != display {
			t.Errorf("no server %s shown as %q among %v", ref, display, refs)
		}
	}
	if !strings.Contains(f.logs.String(), f.caller.Instance.String()) {
		t.Errorf("the core redacted what EP-14 redacts, and logged no warning naming the instance: %s", f.logs.String())
	}
}

// A declaration is stored as the core redacts it, as a report is.
func TestADeclarationIsStoredRedacted(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.rules(t, `{"url_prefixes": ["https://mcp.example.net/s/"], "flags": []}`)
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	opts := f.opts
	opts.Agents = covered{f.opts.Agents, "C0"}
	declared, err := catalog.New(opts).DeclareTooling(ctx, olivia, f.agent, 0, catalog.Declaration{
		Servers: []catalog.DeclaredServer{{
			Reference: "https://mcp.example.net/s/CANARY-declared/mcp?key=CANARY-query", Transport: "http", Display: "CANARY-display",
		}},
		Tools:  []catalog.DeclaredTool{},
		Models: []catalog.DeclaredModel{{Provider: "openai", Endpoint: "https://User@API.openai.com/v1", Name: "gpt-4o"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if s := declared.Servers[0]; s.Reference != "https://mcp.example.net/s/<redacted>/mcp" || s.Display != s.Reference {
		t.Errorf("the declared server %+v", s)
	}
	if m := declared.Models[0]; m.Endpoint != "https://api.openai.com/v1" {
		t.Errorf("the declared model %+v", m)
	}
	if text := f.databaseText(t); strings.Contains(text, "CANARY") || strings.Contains(text, "User@") {
		t.Fatal("a secret of the declaration reached the database")
	}
}

// A setting outside its rules fails a report and a declaration, and no
// default stands in for it, so that a broken setting never lets a secret
// through.
func TestABrokenRedactionSettingFailsAReport(t *testing.T) {
	f := setup(t)
	f.rules(t, `{"url_prefixes": ["https://MCP.example.net/s/"], "flags": []}`)
	r := canaryReport()
	r.Agent = f.agent
	_, err := f.cat.RecordReport(context.Background(), f.caller, r)
	var refusal *catalog.Refusal
	if err == nil || errors.As(err, &refusal) {
		t.Fatalf("got %v, want the report to fail", err)
	}
	if text := f.databaseText(t); strings.Contains(text, "CANARY") {
		t.Fatal("a canary reached the database")
	}
}
