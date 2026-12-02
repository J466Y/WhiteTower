package rest_test

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/api/events"
	"github.com/J466Y/WhiteTower/internal/api/rest"
	"github.com/J466Y/WhiteTower/internal/api/rest/resttest"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/catalog"
	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/clock/clocktest"
	"github.com/J466Y/WhiteTower/internal/platform/db/dbtest"
	"github.com/J466Y/WhiteTower/pkg/apiclient"
)

// The people of the tests of agents' tooling: Owen owns the agent, Alice is
// of the advisory committee, Bob owns no agent, and Omar is an operator.
var (
	owen  = auth.Principal{ID: "0192f2c4-8d1e-7c3a-9b2f-5e1d2c3b4a80", Kind: auth.Human, Roles: []string{string(authz.RoleOwner)}}
	alice = auth.Principal{ID: "0192f2c4-8d1e-7c3a-9b2f-5e1d2c3b4a81", Kind: auth.Human, Roles: []string{string(authz.RoleAdvisory)}}
	bob   = auth.Principal{ID: "0192f2c4-8d1e-7c3a-9b2f-5e1d2c3b4a82", Kind: auth.Human, Roles: []string{string(authz.RoleOwner)}}
	omar  = auth.Principal{ID: "0192f2c4-8d1e-7c3a-9b2f-5e1d2c3b4a83", Kind: auth.Human, Roles: []string{string(authz.RoleOperator)}}
)

// toolingFixture is the public API, with the real authorizer, over a catalog
// whose built-in tool and model gpt-4o are approved, and an agent that Owen
// owns.
type toolingFixture struct {
	api   *resttest.Server
	agent uuid.UUID
	web   uuid.UUID
	gpt   uuid.UUID
}

func toolingAPI(t *testing.T) *toolingFixture {
	t.Helper()
	ctx := context.Background()
	pool := dbtest.New(t).Open(t)
	eventCatalog, err := audit.LoadCatalog(events.Files)
	if err != nil {
		t.Fatal(err)
	}
	clk := clocktest.New(time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC))
	creator, useCase, agent := uuid.New(), uuid.New(), uuid.New()
	people := map[string]string{adam.ID: "Adam Advisory", owen.ID: "Owen Owner", alice.ID: "Alice Advisory", bob.ID: "Bob Owner", omar.ID: "Omar Operator", creator.String(): "Cora Creator"}
	for id, name := range people {
		if _, err := pool.Exec(ctx, `INSERT INTO whitetower.principals (id, kind, issuer, subject, display_name) VALUES ($1, 'human', 'https://idp.example.com', $2, $3)`, id, id, name); err != nil {
			t.Fatal(err)
		}
	}
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO whitetower.use_cases (id, title, description, business_justification, created_by) VALUES ($1, 'Use', 'Use.', 'Use.', $2)`, []any{useCase, creator}},
		{`INSERT INTO whitetower.agents (id, slug, name, description, kind, risk_tier, use_case_id, created_by)
		  VALUES ($1, 'invoice-triage', 'Invoice triage', 'An agent.', 'in_house', 'low', $2, $3)`, []any{agent, useCase, creator}},
		{`INSERT INTO whitetower.agent_owners (id, agent_id, principal_id, role, assigned_by) VALUES ($1, $2, $3, 'primary', $4)`, []any{uuid.New(), agent, owen.ID, creator}},
	} {
		if _, err := pool.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	cat := catalog.New(catalog.Options{
		DB: pool, Clock: clk, Writer: audit.NewWriter(eventCatalog, clk), Policies: catalog.NoPolicies{}, Authorizer: authz.NewAuthorizer(),
		Agents: inventory.New(inventory.Options{DB: pool, Clock: clk, HaltCoverage: inventory.NoHaltCoverage{}}),
	})
	if _, err := cat.RecordReport(ctx, catalog.ReportCaller{Instance: registeredInstance(t, pool, creator), Agents: []uuid.UUID{agent}}, catalog.Report{
		Agent: agent,
		Tools: []catalog.ReportedTool{{Kind: "builtin", Origin: "provider", Provider: "openai", Type: "web_search", Name: "web_search"}},
		Models: []catalog.ReportedModel{
			{Provider: "openai", Endpoint: "https://api.openai.com/v1", Name: "gpt-4o"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	f := &toolingFixture{api: resttest.New(t, rest.Options{Authorizer: authz.NewAuthorizer(), Catalog: cat}), agent: agent}
	tools, _, err := cat.ListTools(ctx, catalog.ToolFilter{}, nil, 10)
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools %+v %v", tools, err)
	}
	models, _, err := cat.ListModels(ctx, catalog.ModelFilter{}, "", 10)
	if err != nil || len(models) != 1 {
		t.Fatalf("models %+v %v", models, err)
	}
	if _, err := cat.ApproveTool(ctx, adam, tools[0].ID, tools[0].Version, catalog.ToolApproval{}); err != nil {
		t.Fatal(err)
	}
	if _, err := cat.ApproveModel(ctx, adam, models[0].ID, models[0].Version, ""); err != nil {
		t.Fatal(err)
	}
	f.web, f.gpt = tools[0].ID, models[0].ID
	return f
}

// The requests to enable tooling go through the API with the real
// authorizer: an owner asks for their agent only, someone with no part in
// the agent approves, and a decline only denies.
//
// Security test ST-81: Nobody approves their own request to enable tooling, through the API
func TestAgentToolingRequestsThroughTheAPI(t *testing.T) {
	f := toolingAPI(t)
	ctx := context.Background()
	web := apiclient.RequestAgentToolingJSONRequestBody{
		Entry:  apiclient.ToolingEntrySelector{EntryType: apiclient.CatalogEntryTypeTool, EntryId: f.web},
		Reason: "Searches the web for vendors.",
	}
	for _, tt := range []struct {
		who    auth.Principal
		status int
	}{
		{bob, http.StatusForbidden},
		{omar, http.StatusForbidden},
		{custodian, http.StatusForbidden},
	} {
		res, err := f.api.Client.RequestAgentToolingWithResponse(ctx, f.agent, web, resttest.As(tt.who))
		if err != nil || res.StatusCode() != tt.status {
			t.Fatalf("a request by %v: %v %d %s", tt.who.Roles, err, res.StatusCode(), res.Body)
		}
	}
	missing, err := f.api.Client.RequestAgentToolingWithResponse(ctx, uuid.New(), web, resttest.As(owen))
	if err != nil || missing.StatusCode() != http.StatusNotFound {
		t.Fatalf("a request for an agent that does not exist: %v %d", err, missing.StatusCode())
	}
	requested, err := f.api.Client.RequestAgentToolingWithResponse(ctx, f.agent, web, resttest.As(owen))
	if err != nil || requested.JSON201 == nil {
		t.Fatalf("%v %d %s", err, requested.StatusCode(), requested.Body)
	}
	if r := requested.JSON201; r.Status != apiclient.CatalogRequestStatusPending || r.AgentId != f.agent || r.Entry.EntryId != f.web ||
		r.Entry.Key != "provider.openai/web_search" || r.RequestedBy.Id.String() != owen.ID || r.RequestedBy.DisplayName == nil ||
		*r.RequestedBy.DisplayName != "Owen Owner" || r.DecidedBy != nil || r.Enabled != nil {
		t.Fatalf("the pending request %s", requested.Body)
	}
	again, err := f.api.Client.RequestAgentToolingWithResponse(ctx, f.agent, web, resttest.As(alice))
	if err != nil || again.StatusCode() != http.StatusConflict {
		t.Fatalf("a second pending request: %v %d %s", err, again.StatusCode(), again.Body)
	}

	// Only someone with no part in the agent approves: not an owner, who
	// lacks the permission, and not the requester.
	id := requested.JSON201.Id
	gpt, err := f.api.Client.RequestAgentToolingWithResponse(ctx, f.agent, apiclient.RequestAgentToolingJSONRequestBody{
		Entry:  apiclient.ToolingEntrySelector{EntryType: apiclient.CatalogEntryTypeModel, EntryId: f.gpt},
		Reason: "Summarizes invoices.",
	}, resttest.As(alice))
	if err != nil || gpt.JSON201 == nil {
		t.Fatalf("%v %d %s", err, gpt.StatusCode(), gpt.Body)
	}
	for _, tt := range []struct {
		who     auth.Principal
		request uuid.UUID
		status  int
	}{
		{owen, id, http.StatusForbidden},
		{alice, gpt.JSON201.Id, http.StatusForbidden},
		{auditor, id, http.StatusForbidden},
		{custodian, id, http.StatusForbidden},
		{adam, uuid.New(), http.StatusNotFound},
	} {
		res, err := f.api.Client.ApproveAgentToolingRequestWithResponse(ctx, f.agent, tt.request, apiclient.ApproveAgentToolingRequestJSONRequestBody{}, resttest.As(tt.who))
		if err != nil || res.StatusCode() != tt.status {
			t.Fatalf("an approval by %v: %v %d %s", tt.who.Roles, err, res.StatusCode(), res.Body)
		}
	}
	approved, err := f.api.Client.ApproveAgentToolingRequestWithResponse(ctx, f.agent, id,
		apiclient.ApproveAgentToolingRequestJSONRequestBody{Comment: new("Vendors are public.")}, resttest.As(adam))
	if err != nil || approved.JSON200 == nil {
		t.Fatalf("%v %d %s", err, approved.StatusCode(), approved.Body)
	}
	if r := approved.JSON200; r.Status != apiclient.CatalogRequestStatusApproved || r.DecidedBy == nil || r.DecidedBy.Id.String() != adam.ID ||
		r.DecidedAt == nil || r.Comment == nil || *r.Comment != "Vendors are public." || r.Enabled == nil || len(*r.Enabled) != 1 ||
		(*r.Enabled)[0].EntryId != f.web || (*r.Enabled)[0].EntryType != apiclient.CatalogEntryTypeTool {
		t.Fatalf("the approved request %s", approved.Body)
	}
	decided, err := f.api.Client.DeclineAgentToolingRequestWithResponse(ctx, f.agent, id, apiclient.DeclineAgentToolingRequestJSONRequestBody{Reason: "No."}, resttest.As(adam))
	if err != nil || decided.StatusCode() != http.StatusConflict {
		t.Fatalf("a decided request declined: %v %d %s", err, decided.StatusCode(), decided.Body)
	}

	// A decline only denies: the requester declines their own request.
	declined, err := f.api.Client.DeclineAgentToolingRequestWithResponse(ctx, f.agent, gpt.JSON201.Id,
		apiclient.DeclineAgentToolingRequestJSONRequestBody{Reason: "Not needed."}, resttest.As(alice))
	if err != nil || declined.JSON200 == nil {
		t.Fatalf("%v %d %s", err, declined.StatusCode(), declined.Body)
	}
	if r := declined.JSON200; r.Status != apiclient.CatalogRequestStatusDeclined || r.Comment == nil || *r.Comment != "Not needed." || r.Enabled != nil {
		t.Fatalf("the declined request %s", declined.Body)
	}

	// The requests a page at a time, newest first, and by status.
	var ids []uuid.UUID
	params := &apiclient.ListAgentToolingRequestsParams{Limit: new(1)}
	for {
		res, err := f.api.Client.ListAgentToolingRequestsWithResponse(ctx, f.agent, params, resttest.As(auditor))
		if err != nil || res.JSON200 == nil {
			t.Fatalf("%v %d %s", err, res.StatusCode(), res.Body)
		}
		for _, r := range res.JSON200.Requests {
			ids = append(ids, r.Id)
		}
		if res.JSON200.NextCursor == nil {
			break
		}
		params.Cursor = res.JSON200.NextCursor
	}
	if len(ids) != 2 || ids[0] != gpt.JSON201.Id || ids[1] != id {
		t.Fatalf("request pages %v", ids)
	}
	approvedOnly, err := f.api.Client.ListAgentToolingRequestsWithResponse(ctx, f.agent,
		&apiclient.ListAgentToolingRequestsParams{Status: &[]apiclient.CatalogRequestStatus{apiclient.CatalogRequestStatusApproved}}, resttest.As(auditor))
	if err != nil || approvedOnly.JSON200 == nil || len(approvedOnly.JSON200.Requests) != 1 || approvedOnly.JSON200.Requests[0].Id != id {
		t.Fatalf("the approved requests: %v %s", err, approvedOnly.Body)
	}
	for _, tt := range []struct {
		agent  uuid.UUID
		params *apiclient.ListAgentToolingRequestsParams
		who    auth.Principal
		status int
	}{
		{uuid.New(), nil, auditor, http.StatusNotFound},
		{f.agent, &apiclient.ListAgentToolingRequestsParams{Cursor: new("not-a-cursor")}, auditor, http.StatusBadRequest},
		{f.agent, nil, unscoped, http.StatusForbidden},
		{f.agent, nil, custodian, http.StatusForbidden},
	} {
		res, err := f.api.Client.ListAgentToolingRequestsWithResponse(ctx, tt.agent, tt.params, resttest.As(tt.who))
		if err != nil || res.StatusCode() != tt.status {
			t.Fatalf("a list: %v %d %s", err, res.StatusCode(), res.Body)
		}
	}
}

// A disable goes through the API at once, for the agent's owners, the
// advisory committee and operators, and leaves out what is not enabled.
func TestDisablingAgentToolingThroughTheAPI(t *testing.T) {
	f := toolingAPI(t)
	ctx := context.Background()
	requested, err := f.api.Client.RequestAgentToolingWithResponse(ctx, f.agent, apiclient.RequestAgentToolingJSONRequestBody{
		Entry: apiclient.ToolingEntrySelector{EntryType: apiclient.CatalogEntryTypeTool, EntryId: f.web}, Reason: "Searches.",
	}, resttest.As(owen))
	if err != nil || requested.JSON201 == nil {
		t.Fatalf("%v %d %s", err, requested.StatusCode(), requested.Body)
	}
	if res, err := f.api.Client.ApproveAgentToolingRequestWithResponse(ctx, f.agent, requested.JSON201.Id,
		apiclient.ApproveAgentToolingRequestJSONRequestBody{}, resttest.As(adam)); err != nil || res.JSON200 == nil {
		t.Fatalf("%v %d %s", err, res.StatusCode(), res.Body)
	}
	body := apiclient.DisableAgentToolingJSONRequestBody{
		Entries: []apiclient.ToolingEntrySelector{
			{EntryType: apiclient.CatalogEntryTypeTool, EntryId: f.web},
			{EntryType: apiclient.CatalogEntryTypeModel, EntryId: f.gpt},
		},
		Reason: "Searches the wrong vendors.",
	}
	for _, tt := range []struct {
		who    auth.Principal
		reason string
		status int
	}{
		{bob, body.Reason, http.StatusForbidden},
		{auditor, body.Reason, http.StatusForbidden},
		{custodian, body.Reason, http.StatusForbidden},
		{owen, " ", http.StatusBadRequest},
	} {
		b := body
		b.Reason = tt.reason
		res, err := f.api.Client.DisableAgentToolingWithResponse(ctx, f.agent, b, resttest.As(tt.who))
		if err != nil || res.StatusCode() != tt.status {
			t.Fatalf("a disable by %v: %v %d %s", tt.who.Roles, err, res.StatusCode(), res.Body)
		}
	}
	disabled, err := f.api.Client.DisableAgentToolingWithResponse(ctx, f.agent, body, resttest.As(omar))
	if err != nil || disabled.JSON200 == nil {
		t.Fatalf("%v %d %s", err, disabled.StatusCode(), disabled.Body)
	}
	if e := disabled.JSON200.Entries; len(e) != 1 || e[0].EntryId != f.web || e[0].EntryType != apiclient.CatalogEntryTypeTool ||
		e[0].Key != "provider.openai/web_search" {
		t.Fatalf("the disabled entries %s", disabled.Body)
	}
	again, err := f.api.Client.DisableAgentToolingWithResponse(ctx, f.agent, body, resttest.As(owen))
	if err != nil || again.JSON200 == nil || len(again.JSON200.Entries) != 0 {
		t.Fatalf("a second disable: %v %d %s", err, again.StatusCode(), again.Body)
	}
}

// A declaration goes through the API with the ETag of the version read, for
// the agent's owners and operators, and a body with the escape of a lone
// surrogate is refused before it is decoded.
func TestDeclaringAgentToolingThroughTheAPI(t *testing.T) {
	f := toolingAPI(t)
	ctx := context.Background()
	empty, err := f.api.Client.GetAgentDeclaredToolingWithResponse(ctx, f.agent, resttest.As(auditor))
	if err != nil || empty.JSON200 == nil || empty.HTTPResponse.Header.Get("ETag") != `"0"` || len(empty.JSON200.Servers) != 0 ||
		empty.JSON200.Servers == nil || empty.JSON200.DeclaredBy != nil {
		t.Fatalf("an agent without a declaration: %v %d %s", err, empty.StatusCode(), empty.Body)
	}
	body := apiclient.DeclareAgentToolingJSONRequestBody{
		Servers: []apiclient.DeclaredServer{{Reference: "https://api.githubcopilot.com/mcp/", Transport: apiclient.DeclaredServerTransportHttp, Name: new("github")}},
		Tools:   []apiclient.DeclaredTool{{Kind: apiclient.ToolKindMcp, Name: "create_issue", Server: new(0)}},
		Models:  []apiclient.DeclaredModel{{Provider: "openai", Endpoint: "https://api.openai.com/v1", Name: "gpt-4o"}},
	}
	for _, tt := range []struct {
		who     auth.Principal
		ifMatch *string
		status  int
	}{
		{owen, nil, http.StatusPreconditionRequired},
		{owen, new(`"3"`), http.StatusPreconditionFailed},
		{bob, new(`"0"`), http.StatusForbidden},
		{alice, new(`"0"`), http.StatusForbidden},
		{custodian, new(`"0"`), http.StatusForbidden},
	} {
		res, err := f.api.Client.DeclareAgentToolingWithResponse(ctx, f.agent, &apiclient.DeclareAgentToolingParams{IfMatch: tt.ifMatch}, body, resttest.As(tt.who))
		if err != nil || res.StatusCode() != tt.status {
			t.Fatalf("a declaration by %v with If-Match %v: %v %d %s", tt.who.Roles, tt.ifMatch, err, res.StatusCode(), res.Body)
		}
	}
	lone := []byte(`{"servers":[{"reference":"https://api.githubcopilot.com/mcp/","transport":"http","name":"git\ud800hub"}],"tools":[],"models":[]}`)
	refusedBody, err := f.api.Client.DeclareAgentToolingWithBodyWithResponse(ctx, f.agent, &apiclient.DeclareAgentToolingParams{IfMatch: new(`"0"`)},
		"application/json", bytes.NewReader(lone), resttest.As(owen))
	if err != nil || refusedBody.StatusCode() != http.StatusBadRequest {
		t.Fatalf("a lone surrogate's escape: %v %d %s", err, refusedBody.StatusCode(), refusedBody.Body)
	}
	declared, err := f.api.Client.DeclareAgentToolingWithResponse(ctx, f.agent, &apiclient.DeclareAgentToolingParams{IfMatch: new(`"0"`)}, body, resttest.As(owen))
	if err != nil || declared.JSON200 == nil {
		t.Fatalf("%v %d %s", err, declared.StatusCode(), declared.Body)
	}
	if d := declared.JSON200; declared.HTTPResponse.Header.Get("ETag") != `"1"` || d.DeclaredBy == nil || d.DeclaredBy.Id.String() != owen.ID ||
		d.DeclaredAt == nil || len(d.Servers) != 1 || d.Servers[0].Name == nil || *d.Servers[0].Name != "github" ||
		d.Servers[0].DisplayForm == nil || *d.Servers[0].DisplayForm != "https://api.githubcopilot.com/mcp/" ||
		len(d.Tools) != 1 || d.Tools[0].Server == nil || *d.Tools[0].Server != 0 || len(d.Models) != 1 {
		t.Fatalf("the declaration %s, ETag %s", declared.Body, declared.HTTPResponse.Header.Get("ETag"))
	}
	read, err := f.api.Client.GetAgentDeclaredToolingWithResponse(ctx, f.agent, resttest.As(omar))
	if err != nil || read.JSON200 == nil || read.HTTPResponse.Header.Get("ETag") != `"1"` || len(read.JSON200.Tools) != 1 {
		t.Fatalf("the declaration read back: %v %d %s", err, read.StatusCode(), read.Body)
	}
	byOperator, err := f.api.Client.DeclareAgentToolingWithResponse(ctx, f.agent, &apiclient.DeclareAgentToolingParams{IfMatch: new(`"1"`)},
		apiclient.DeclareAgentToolingJSONRequestBody{Servers: []apiclient.DeclaredServer{}, Tools: []apiclient.DeclaredTool{}, Models: []apiclient.DeclaredModel{}}, resttest.As(omar))
	if err != nil || byOperator.JSON200 == nil || byOperator.HTTPResponse.Header.Get("ETag") != `"2"` || len(byOperator.JSON200.Servers) != 0 {
		t.Fatalf("an operator's declaration: %v %d %s", err, byOperator.StatusCode(), byOperator.Body)
	}
	missing, err := f.api.Client.GetAgentDeclaredToolingWithResponse(ctx, uuid.New(), resttest.As(auditor))
	if err != nil || missing.StatusCode() != http.StatusNotFound {
		t.Fatalf("the declaration of an agent that does not exist: %v %d", err, missing.StatusCode())
	}
}

// An agent's tooling goes through the API a page at a time: what is enabled
// for it, with its request, and what is declared, with whoever declared it.
func TestAnAgentsToolingThroughTheAPI(t *testing.T) {
	f := toolingAPI(t)
	ctx := context.Background()
	requested, err := f.api.Client.RequestAgentToolingWithResponse(ctx, f.agent, apiclient.RequestAgentToolingJSONRequestBody{
		Entry: apiclient.ToolingEntrySelector{EntryType: apiclient.CatalogEntryTypeTool, EntryId: f.web}, Reason: "Searches.",
	}, resttest.As(owen))
	if err != nil || requested.JSON201 == nil {
		t.Fatalf("%v %d %s", err, requested.StatusCode(), requested.Body)
	}
	if res, err := f.api.Client.ApproveAgentToolingRequestWithResponse(ctx, f.agent, requested.JSON201.Id,
		apiclient.ApproveAgentToolingRequestJSONRequestBody{}, resttest.As(adam)); err != nil || res.JSON200 == nil {
		t.Fatalf("%v %d %s", err, res.StatusCode(), res.Body)
	}
	if res, err := f.api.Client.DeclareAgentToolingWithResponse(ctx, f.agent, &apiclient.DeclareAgentToolingParams{IfMatch: new(`"0"`)},
		apiclient.DeclareAgentToolingJSONRequestBody{
			Servers: []apiclient.DeclaredServer{}, Tools: []apiclient.DeclaredTool{},
			Models: []apiclient.DeclaredModel{{Provider: "openai", Endpoint: "https://api.openai.com/v1", Name: "gpt-4o"}},
		}, resttest.As(owen)); err != nil || res.JSON200 == nil {
		t.Fatalf("%v %d %s", err, res.StatusCode(), res.Body)
	}
	var entries []apiclient.AgentToolingEntry
	params := &apiclient.ListAgentToolingParams{Limit: new(1)}
	for {
		res, err := f.api.Client.ListAgentToolingWithResponse(ctx, f.agent, params, resttest.As(auditor))
		if err != nil || res.JSON200 == nil {
			t.Fatalf("%v %d %s", err, res.StatusCode(), res.Body)
		}
		entries = append(entries, res.JSON200.Entries...)
		if res.JSON200.NextCursor == nil {
			break
		}
		params.Cursor = res.JSON200.NextCursor
	}
	if len(entries) != 2 {
		t.Fatalf("the agent's tooling %+v", entries)
	}
	if web := entries[0]; web.Key != "provider.openai/web_search" || !web.Enabled || web.EnabledAt == nil || web.RequestId == nil ||
		*web.RequestId != requested.JSON201.Id || web.Declared || web.Blocked || web.Status != apiclient.CatalogStatusApproved ||
		len(web.Observations) != 1 || web.Observations[0].Source != apiclient.Report || !web.Observations[0].Current {
		t.Fatalf("the enabled and reported tool %+v", web)
	}
	// The model is reported, and declared.
	gpt := entries[1]
	if gpt.Key != "openai/gpt-4o" || gpt.Enabled || !gpt.Declared || len(gpt.Observations) != 2 || gpt.Observations[0].Source != apiclient.Report {
		t.Fatalf("the declared model %+v", gpt)
	}
	if o := gpt.Observations[1]; o.Source != apiclient.Declaration || o.DeclaredBy == nil ||
		o.DeclaredBy.Id.String() != owen.ID || o.InstanceId != nil || o.Origin != nil || !o.Current {
		t.Fatalf("the model's declaration %+v", o)
	}
	enabled, err := f.api.Client.ListAgentToolingWithResponse(ctx, f.agent, &apiclient.ListAgentToolingParams{Enabled: new(true)}, resttest.As(auditor))
	if err != nil || enabled.JSON200 == nil || len(enabled.JSON200.Entries) != 1 || enabled.JSON200.Entries[0].EntryId != f.web {
		t.Fatalf("the enabled entries: %v %s", err, enabled.Body)
	}
	for _, tt := range []struct {
		agent  uuid.UUID
		params *apiclient.ListAgentToolingParams
		who    auth.Principal
		status int
	}{
		{uuid.New(), nil, auditor, http.StatusNotFound},
		{f.agent, &apiclient.ListAgentToolingParams{Cursor: new("not-a-cursor")}, auditor, http.StatusBadRequest},
		{f.agent, nil, unscoped, http.StatusForbidden},
		{f.agent, nil, custodian, http.StatusForbidden},
	} {
		res, err := f.api.Client.ListAgentToolingWithResponse(ctx, tt.agent, tt.params, resttest.As(tt.who))
		if err != nil || res.StatusCode() != tt.status {
			t.Fatalf("a list: %v %d %s", err, res.StatusCode(), res.Body)
		}
	}
}
