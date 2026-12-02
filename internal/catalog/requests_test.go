package catalog_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/catalog"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// openItems counts the open items of a kind about a subject in the advisory
// committee's inbox.
func (f *fixture) openItems(t *testing.T, kind string, subject uuid.UUID) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM whitetower.inbox_items
		WHERE kind = $1 AND subject_id = $2 AND role = 'advisory' AND resolved_at IS NULL`, kind, subject).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// impatientPool opens connections that wait at most 200 ms for a lock.
func (f *fixture) impatientPool(t *testing.T) *db.DB {
	t.Helper()
	cfg := f.database.Config
	cfg.URL += "&lock_timeout=200ms"
	pool, err := db.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// impatient returns the catalog on connections that wait at most 200 ms for
// a lock.
func (f *fixture) impatient(t *testing.T) *catalog.Catalog {
	t.Helper()
	opts := f.opts
	opts.DB = f.impatientPool(t)
	return catalog.New(opts)
}

// holding begins a transaction on a connection of its own, runs the
// statements given in it, and keeps their locks until the test ends.
func (f *fixture) holding(t *testing.T, statements ...string) {
	t.Helper()
	ctx := context.Background()
	conn, err := f.pool.Connect(ctx, "holder", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range statements {
		if _, err := tx.Exec(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
}

// toolOf is a tool as a request names it.
func toolOf(tool catalog.Tool) catalog.EntrySelector {
	return catalog.EntrySelector{Type: "tool", ID: tool.ID}
}

func TestARequestApprovedBySomeoneElseEnablesWhatItNames(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	dave := f.person(t, "Dave Delegate", "owner")
	f.own(t, f.agent, dave, "delegate", false)
	issue := f.tool(t, "githubcopilot/create_issue")
	f.clk.Advance(time.Hour)
	req, err := f.cat.RequestTooling(ctx, dave, f.agent, toolOf(issue), "Files the issues it finds.")
	if err != nil {
		t.Fatal(err)
	}
	entry := catalog.EntryRef{Type: "tool", ID: issue.ID, Key: "githubcopilot/create_issue"}
	if req.Status != "pending" || req.Agent != f.agent || req.Entry != entry || req.Reason != "Files the issues it finds." ||
		req.RequestedBy != (catalog.Person{ID: uuid.MustParse(dave.ID), DisplayName: "Dave Delegate", Status: "active"}) ||
		!req.RequestedAt.Equal(epoch.Add(time.Hour)) || req.DecidedBy != nil || req.DecidedAt != nil || len(req.Enabled) != 0 {
		t.Fatalf("request %+v", req)
	}
	if n := f.openItems(t, "tooling_request", req.ID); n != 1 {
		t.Fatalf("%d items in the advisory committee's inbox, want 1", n)
	}
	if agent := f.itemAgent(t, req.ID); agent != f.agent.String() {
		t.Errorf("the request's item names the agent %q, want %s", agent, f.agent)
	}
	ref := sha(`{"name":"create_issue","server":"https://api.githubcopilot.com/mcp/"}`)
	requested := f.events(t, "whitetower.tooling.requested.v1")
	if len(requested) != 1 || requested[0].Subject != f.agent.String() || requested[0].Data.RequestID != req.ID.String() ||
		requested[0].Data.Actor["type"] != "human" || requested[0].Data.Actor["id"] != dave.ID || requested[0].Data.Reason != req.Reason ||
		requested[0].Data.Entry.Type != "tool" || requested[0].Data.Entry.Key != entry.Key || requested[0].Data.Entry.ReferenceSHA256 != ref {
		t.Fatalf("requested events %+v", requested)
	}

	f.clk.Advance(time.Hour)
	got, err := f.cat.ApproveToolingRequest(ctx, f.adam, f.agent, req.ID, "Needed for triage.")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "approved" || got.DecidedBy == nil || got.DecidedBy.ID != uuid.MustParse(f.adam.ID) || got.DecidedAt == nil ||
		!got.DecidedAt.Equal(epoch.Add(2*time.Hour)) || got.Comment != "Needed for triage." || len(got.Enabled) != 1 || got.Enabled[0] != entry {
		t.Fatalf("approved request %+v", got)
	}
	if n := f.openItems(t, "tooling_request", req.ID); n != 0 {
		t.Fatalf("%d items still in the inbox", n)
	}
	enabled := f.events(t, "whitetower.tooling.enabled.v1")
	if len(enabled) != 1 || enabled[0].Subject != f.agent.String() || enabled[0].Data.RequestID != req.ID.String() ||
		enabled[0].Data.RequestedBy != dave.ID || enabled[0].Data.Actor["id"] != f.adam.ID || len(enabled[0].Data.Entries) != 1 ||
		enabled[0].Data.Entries[0].Key != entry.Key || enabled[0].Data.Entries[0].ReferenceSHA256 != ref {
		t.Fatalf("enabled events %+v", enabled)
	}
	for _, e := range append(requested, enabled...) {
		if bytes.Contains(e.Canonical, []byte("githubcopilot.com")) {
			t.Errorf("an event carries a reference in clear: %s", e.Canonical)
		}
	}
	list, more, err := f.cat.ToolingRequests(ctx, f.agent, nil, nil, 10)
	if err != nil || more || len(list) != 1 || list[0].ID != req.ID || list[0].Status != "approved" {
		t.Fatalf("the agent's requests %+v %v %v", list, more, err)
	}

	// What is enabled is not asked for again, and a request is decided once.
	_, err = f.cat.RequestTooling(ctx, dave, f.agent, toolOf(issue), "Again.")
	refused(t, err, catalog.Conflict)
	_, err = f.cat.DeclineToolingRequest(ctx, f.adam, f.agent, req.ID, "Too late.")
	refused(t, err, catalog.Conflict)
}

func TestAServerRequestEnablesTheApprovedToolsItRecorded(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	f.record(t, f.agent, catalog.Report{
		Servers: []catalog.ReportedServer{{Reference: github, Transport: "http", Origin: "agent"}},
		Tools:   []catalog.ReportedTool{{Kind: "mcp", Origin: "agent", Server: new(0), Name: "list_issues", Definition: sha(listDefinition)}},
	})
	f.store(t, []byte(listDefinition))
	gh := catalog.EntrySelector{Type: "server", ID: mustServerID(t, f, "githubcopilot")}
	first, err := f.cat.RequestTooling(ctx, olivia, f.agent, gh, "Files issues.")
	if err != nil {
		t.Fatal(err)
	}
	// A tool approved after the request was made is not enabled by it.
	list := f.tool(t, "githubcopilot/list_issues")
	if _, err := f.cat.ApproveTool(ctx, f.adam, list.ID, list.Version, catalog.ToolApproval{Definition: sha(listDefinition)}); err != nil {
		t.Fatal(err)
	}
	got, err := f.cat.ApproveToolingRequest(ctx, f.adam, f.agent, first.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Entry.Type != "server" || got.Entry.Key != "githubcopilot" || got.Comment != "" || len(got.Enabled) != 1 ||
		got.Enabled[0].Key != "githubcopilot/create_issue" {
		t.Fatalf("the first request %+v", got)
	}
	// A new request records both tools, and its approval enables only the
	// one not enabled yet.
	second, err := f.cat.RequestTooling(ctx, olivia, f.agent, gh, "Lists them too.")
	if err != nil {
		t.Fatal(err)
	}
	if got, err = f.cat.ApproveToolingRequest(ctx, f.adam, f.agent, second.ID, ""); err != nil {
		t.Fatal(err)
	}
	if len(got.Enabled) != 1 || got.Enabled[0].Key != "githubcopilot/list_issues" {
		t.Fatalf("the second request %+v", got)
	}
	// Once every approved tool is enabled, a request for the server is
	// refused.
	_, err = f.cat.RequestTooling(ctx, olivia, f.agent, gh, "Everything.")
	refused(t, err, catalog.Conflict)
	if n := len(f.events(t, "whitetower.tooling.enabled.v1")); n != 2 {
		t.Fatalf("%d enabled events, want 2", n)
	}
}

// Security test ST-81: Nobody approves their own request to enable tooling, nor anyone with a part in the agent
func TestNobodyWithAPartInTheAgentApprovesItsTooling(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	alice := f.person(t, "Alice Advisory", "advisory")
	olivia := f.creator(t, f.agent)
	olivia.Roles = []string{"owner", "advisory"}
	dave, fred := f.person(t, "Dave Delegate", "advisory"), f.person(t, "Fred Former", "advisory")
	f.own(t, f.agent, olivia, "primary", false)
	f.own(t, f.agent, dave, "delegate", false)
	f.own(t, f.agent, fred, "delegate", true)
	breakglass, unscoped := f.adam, f.adam
	breakglass.Name, breakglass.IsBreakglass = "Adam in a break-glass session", true
	unscoped.Name, unscoped.Scopes = "Adam's token without tooling.enable.approve", []string{string(authz.PermissionCatalogView)}
	req, err := f.cat.RequestTooling(ctx, alice, f.agent, toolOf(f.tool(t, "provider.openai/web_search")), "Searches the web.")
	if err != nil {
		t.Fatal(err)
	}
	for _, caller := range []auth.Principal{
		alice, dave, fred, olivia, f.serviceAccount(t, "advisory"), breakglass, unscoped, f.person(t, "Steve Steering", "steering"),
	} {
		t.Run(caller.Name+" may not approve", func(t *testing.T) {
			_, err := f.cat.ApproveToolingRequest(ctx, caller, f.agent, req.ID, "")
			refused(t, err, catalog.Forbidden)
		})
	}
	if list, _, err := f.cat.ToolingRequests(ctx, f.agent, []string{"pending"}, nil, 10); err != nil || len(list) != 1 {
		t.Fatalf("the request is no longer pending: %+v %v", list, err)
	}
	if n := len(f.events(t, "whitetower.tooling.enabled.v1")); n != 0 {
		t.Fatalf("%d enabled events", n)
	}
	if _, err := f.cat.ApproveToolingRequest(ctx, f.adam, f.agent, req.ID, ""); err != nil {
		t.Fatalf("an approval by someone with no part in the agent: %v", err)
	}
	// Whoever created an agent and its use case approves nothing for it,
	// although they never owned it.
	cora := f.creator(t, f.other)
	cora.Name, cora.Roles = "Cora Creator", []string{"advisory"}
	other, err := f.cat.RequestTooling(ctx, alice, f.other, toolOf(f.tool(t, "provider.openai/web_search")), "Searches the web.")
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.cat.ApproveToolingRequest(ctx, cora, f.other, other.ID, "")
	refused(t, err, catalog.Forbidden)

	// A decline only denies: the requester may decline their own request.
	gpt := catalog.EntrySelector{Type: "model", ID: f.model(t, "openai/gpt-4o").ID}
	own, err := f.cat.RequestTooling(ctx, alice, f.agent, gpt, "Summarizes invoices.")
	if err != nil {
		t.Fatal(err)
	}
	declined, err := f.cat.DeclineToolingRequest(ctx, alice, f.agent, own.ID, "Not needed after all.")
	if err != nil {
		t.Fatal(err)
	}
	if declined.Status != "declined" || declined.Comment != "Not needed after all." || declined.DecidedBy == nil ||
		declined.DecidedBy.ID != uuid.MustParse(alice.ID) || len(declined.Enabled) != 0 {
		t.Fatalf("declined request %+v", declined)
	}
	events := f.events(t, "whitetower.tooling.request_declined.v1")
	if len(events) != 1 || events[0].Subject != f.agent.String() || events[0].Data.Reason != "Not needed after all." ||
		events[0].Data.Actor["id"] != alice.ID || events[0].Data.Entry.Key != "openai/gpt-4o" {
		t.Fatalf("declined events %+v", events)
	}
	if n := f.openItems(t, "tooling_request", own.ID); n != 0 {
		t.Fatalf("%d items of a declined request in the inbox", n)
	}
}

func TestARequestIsRefusedWithItsReason(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	acme := mustServerID(t, f, "acme-files")
	f.record(t, f.other, catalog.Report{Tools: []catalog.ReportedTool{{Kind: "function", Origin: "agent", Name: "notify"}}})
	unscoped, unviewing, breakglass := olivia, olivia, f.adam
	unscoped.Scopes = []string{string(authz.PermissionCatalogView)}
	unviewing.Scopes = []string{string(authz.PermissionToolingEnableRequest)}
	breakglass.IsBreakglass = true
	issue := toolOf(f.tool(t, "githubcopilot/create_issue"))
	if _, err := f.cat.RequestTooling(ctx, olivia, f.agent, issue, "Files issues."); err != nil {
		t.Fatal(err)
	}
	// An approved server whose tools all wait for review.
	if _, err := f.cat.ApproveServer(ctx, f.adam, acme, 1, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.exec(t, `UPDATE whitetower.agents SET lifecycle_state = 'retired', retired_at = now() WHERE id = $1`, f.other); err != nil {
		t.Fatal(err)
	}
	web := toolOf(f.tool(t, "provider.openai/web_search"))
	for _, tt := range []struct {
		name   string
		caller auth.Principal
		agent  uuid.UUID
		entry  catalog.EntrySelector
		reason string
		kind   catalog.RefusalKind
	}{
		{"a service account", f.serviceAccount(t, "advisory"), f.agent, web, "Needed.", catalog.Forbidden},
		{"a request without a reason", olivia, f.agent, web, " ", catalog.Invalid},
		{"an entry of no kind", olivia, f.agent, catalog.EntrySelector{Type: "agent", ID: web.ID}, "Needed.", catalog.Invalid},
		{"an agent that does not exist", olivia, uuid.New(), web, "Needed.", catalog.NotFound},
		{"an owner of another agent", f.person(t, "Bob Owner", "owner"), f.agent, web, "Needed.", catalog.Forbidden},
		{"an operator", f.person(t, "Omar Operator", "operator"), f.agent, web, "Needed.", catalog.Forbidden},
		{"a token without tooling.enable.request", unscoped, f.agent, web, "Needed.", catalog.Forbidden},
		{"a token without catalog.view", unviewing, f.agent, web, "Needed.", catalog.Forbidden},
		{"a break-glass session", breakglass, f.agent, web, "Needed.", catalog.Forbidden},
		{"a retired agent", f.adam, f.other, web, "Needed.", catalog.Conflict},
		{"a tool that waits for review", olivia, f.agent, toolOf(f.tool(t, "acme-files/read_file")), "Needed.", catalog.Conflict},
		{"a tool that does not exist", olivia, f.agent, catalog.EntrySelector{Type: "tool", ID: uuid.New()}, "Needed.", catalog.NotFound},
		{"another agent's own tool", olivia, f.agent, toolOf(f.tool(t, "agent/notify")), "Needed.", catalog.Conflict},
		{"a model that waits for review", olivia, f.agent, catalog.EntrySelector{Type: "model", ID: f.model(t, "gpu-01/llama3.1-8b").ID}, "Needed.", catalog.Conflict},
		{"a server with no approved tool", olivia, f.agent, catalog.EntrySelector{Type: "server", ID: acme}, "Needed.", catalog.Conflict},
		{"a second pending request", f.adam, f.agent, issue, "Needed too.", catalog.Conflict},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := f.cat.RequestTooling(ctx, tt.caller, tt.agent, tt.entry, tt.reason)
			refused(t, err, tt.kind)
		})
	}
	if n := len(f.events(t, "whitetower.tooling.requested.v1")); n != 1 {
		t.Fatalf("%d requested events, want 1", n)
	}
}

func TestAnApprovalIsRefusedWhenItCannotEnable(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	issue := f.tool(t, "githubcopilot/create_issue")
	toServer, err := f.cat.RequestTooling(ctx, olivia, f.agent, catalog.EntrySelector{Type: "server", ID: *issue.Server}, "Files issues.")
	if err != nil {
		t.Fatal(err)
	}
	toTool, err := f.cat.RequestTooling(ctx, olivia, f.agent, toolOf(issue), "Files issues.")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.cat.ApproveToolingRequest(ctx, f.adam, f.agent, toTool.ID, ""); err != nil {
		t.Fatal(err)
	}
	gpt, err := f.cat.RequestTooling(ctx, olivia, f.agent, catalog.EntrySelector{Type: "model", ID: f.model(t, "openai/gpt-4o").ID}, "Summarizes.")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.exec(t, `UPDATE whitetower.agents SET lifecycle_state = 'rejected' WHERE id = $1`, f.agent); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name    string
		agent   uuid.UUID
		request uuid.UUID
		kind    catalog.RefusalKind
	}{
		{"a request already decided", f.agent, toTool.ID, catalog.Conflict},
		{"a request that does not exist", f.agent, uuid.New(), catalog.NotFound},
		{"a request of another agent", f.other, gpt.ID, catalog.NotFound},
		{"a request for a rejected agent", f.agent, gpt.ID, catalog.Conflict},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := f.cat.ApproveToolingRequest(ctx, f.adam, tt.agent, tt.request, "")
			refused(t, err, tt.kind)
		})
	}
	if err := f.exec(t, `UPDATE whitetower.agents SET lifecycle_state = 'validated' WHERE id = $1`, f.agent); err != nil {
		t.Fatal(err)
	}
	// Every tool that the server's request recorded is enabled already.
	_, err = f.cat.ApproveToolingRequest(ctx, f.adam, f.agent, toServer.ID, "")
	refused(t, err, catalog.Conflict)
	if got, err := f.cat.DeclineToolingRequest(ctx, f.adam, f.agent, toServer.ID, "Enabled already."); err != nil || got.Status != "declined" {
		t.Fatalf("a decline of what cannot be approved: %+v %v", got, err)
	}
}

// A decision refuses whoever and whatever it can before it takes any lock:
// while another session holds every request, each refused decision gets its
// refusal at once, never a lock timeout, and an allowed one waits for the
// request (the design of the halt path, section 2).
func TestARefusedToolingDecisionTakesNoLock(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	dave := f.person(t, "Dave Delegate", "advisory")
	f.own(t, f.agent, olivia, "primary", false)
	f.own(t, f.agent, dave, "delegate", false)
	req, err := f.cat.RequestTooling(ctx, olivia, f.agent, catalog.EntrySelector{Type: "model", ID: f.model(t, "openai/gpt-4o").ID}, "Summarizes.")
	if err != nil {
		t.Fatal(err)
	}
	sa := f.serviceAccount(t, "advisory")
	impatient := f.impatient(t)
	f.holding(t, "SELECT 1 FROM whitetower.tooling_requests FOR UPDATE")
	breakglass, unscoped := f.adam, f.adam
	breakglass.IsBreakglass = true
	unscoped.Scopes = []string{string(authz.PermissionCatalogView)}
	for _, tt := range []struct {
		name string
		err  error
		kind catalog.RefusalKind
	}{
		{"an approval by the requester", func() error { _, err := impatient.ApproveToolingRequest(ctx, olivia, f.agent, req.ID, ""); return err }(), catalog.Forbidden},
		{"an approval by a delegate", func() error { _, err := impatient.ApproveToolingRequest(ctx, dave, f.agent, req.ID, ""); return err }(), catalog.Forbidden},
		{"an approval by a service account", func() error { _, err := impatient.ApproveToolingRequest(ctx, sa, f.agent, req.ID, ""); return err }(), catalog.Forbidden},
		{"an approval in a break-glass session", func() error {
			_, err := impatient.ApproveToolingRequest(ctx, breakglass, f.agent, req.ID, "")
			return err
		}(), catalog.Forbidden},
		{"a decline by a token without tooling.enable.approve", func() error {
			_, err := impatient.DeclineToolingRequest(ctx, unscoped, f.agent, req.ID, "No.")
			return err
		}(), catalog.Forbidden},
		{"a decline without a reason", func() error { _, err := impatient.DeclineToolingRequest(ctx, f.adam, f.agent, req.ID, ""); return err }(), catalog.Invalid},
		{"an approval of a request of another agent", func() error { _, err := impatient.ApproveToolingRequest(ctx, f.adam, f.other, req.ID, ""); return err }(), catalog.NotFound},
	} {
		t.Run(tt.name, func(t *testing.T) { refused(t, tt.err, tt.kind) })
	}
	var pgErr *pgconn.PgError
	if _, err := impatient.ApproveToolingRequest(ctx, f.adam, f.agent, req.ID, ""); !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Errorf("an allowed approval: got %v, want a lock timeout", err)
	}
	if _, err := impatient.DeclineToolingRequest(ctx, f.adam, f.agent, req.ID, "No."); !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Errorf("an allowed decline: got %v, want a lock timeout", err)
	}
}

// No change of enablement locks an agent's row or its governance state, so
// it never waits for a halt, and a halt never waits for it.
func TestEnablementWaitsForNoAgentOrStateLock(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	impatient := f.impatient(t)
	f.holding(t, "SELECT 1 FROM whitetower.agents FOR NO KEY UPDATE", "SELECT 1 FROM whitetower.governance_state FOR NO KEY UPDATE")
	gpt := catalog.EntrySelector{Type: "model", ID: f.model(t, "openai/gpt-4o").ID}
	req, err := impatient.RequestTooling(ctx, olivia, f.agent, gpt, "Summarizes.")
	if err != nil {
		t.Fatalf("a request while a halt holds the agent: %v", err)
	}
	if _, err := impatient.ApproveToolingRequest(ctx, f.adam, f.agent, req.ID, ""); err != nil {
		t.Fatalf("an approval while a halt holds the agent: %v", err)
	}
	web, err := impatient.RequestTooling(ctx, olivia, f.agent, toolOf(f.tool(t, "provider.openai/web_search")), "Searches.")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := impatient.DeclineToolingRequest(ctx, f.adam, f.agent, web.ID, "No."); err != nil {
		t.Fatalf("a decline while a halt holds the agent: %v", err)
	}
	if got, err := impatient.DisableTooling(ctx, olivia, f.agent, []catalog.EntrySelector{gpt}, "Restricted."); err != nil || len(got) != 1 {
		t.Fatalf("a disable while a halt holds the agent: %+v %v", got, err)
	}
}

func TestTheRequestsOfAnAgentComeNewestFirst(t *testing.T) {
	f := approved(t)
	ctx := context.Background()
	olivia := f.creator(t, f.agent)
	f.own(t, f.agent, olivia, "primary", false)
	var ids []uuid.UUID
	for _, entry := range []catalog.EntrySelector{
		toolOf(f.tool(t, "githubcopilot/create_issue")), toolOf(f.tool(t, "provider.openai/web_search")),
		{Type: "model", ID: f.model(t, "openai/gpt-4o").ID},
	} {
		r, err := f.cat.RequestTooling(ctx, olivia, f.agent, entry, "Needed.")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, r.ID)
	}
	if _, err := f.cat.DeclineToolingRequest(ctx, f.adam, f.agent, ids[1], "No."); err != nil {
		t.Fatal(err)
	}
	first, more, err := f.cat.ToolingRequests(ctx, f.agent, nil, nil, 2)
	if err != nil || !more || len(first) != 2 || first[0].ID != ids[2] || first[1].ID != ids[1] {
		t.Fatalf("the first page %+v %v %v", first, more, err)
	}
	rest, more, err := f.cat.ToolingRequests(ctx, f.agent, nil, &first[1].ID, 2)
	if err != nil || more || len(rest) != 1 || rest[0].ID != ids[0] {
		t.Fatalf("the second page %+v %v %v", rest, more, err)
	}
	pending, _, err := f.cat.ToolingRequests(ctx, f.agent, []string{"pending"}, nil, 10)
	if err != nil || len(pending) != 2 || pending[0].ID != ids[2] || pending[1].ID != ids[0] {
		t.Fatalf("the pending requests %+v %v", pending, err)
	}
	_, _, err = f.cat.ToolingRequests(ctx, f.agent, []string{"open"}, nil, 10)
	refused(t, err, catalog.Invalid)
	_, _, err = f.cat.ToolingRequests(ctx, uuid.New(), nil, nil, 10)
	refused(t, err, catalog.NotFound)
	if list, _, err := f.cat.ToolingRequests(ctx, f.other, nil, nil, 10); err != nil || len(list) != 0 {
		t.Fatalf("another agent's requests %+v %v", list, err)
	}
}
