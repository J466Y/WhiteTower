package catalog_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/J466Y/WhiteTower/internal/catalog"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
)

// approved is the catalog of the tests of enablement: fullReport's entries
// for the agent, with the server githubcopilot, its tool create_issue, the
// built-in tool and the model gpt-4o approved.
func approved(t *testing.T) *fixture {
	t.Helper()
	f := setup(t)
	ctx := context.Background()
	f.record(t, f.agent, fullReport())
	f.approveIssue(t, []byte(`{"name":"create_issue"}`))
	web := f.tool(t, "provider.openai/web_search")
	if _, err := f.cat.ApproveTool(ctx, f.adam, web.ID, web.Version, catalog.ToolApproval{}); err != nil {
		t.Fatal(err)
	}
	gpt := f.model(t, "openai/gpt-4o")
	if _, err := f.cat.ApproveModel(ctx, f.adam, gpt.ID, gpt.Version, ""); err != nil {
		t.Fatal(err)
	}
	return f
}

// creator returns the person who created the agent and its use case, as
// addAgent adds them.
func (f *fixture) creator(t *testing.T, agent uuid.UUID) auth.Principal {
	t.Helper()
	var id uuid.UUID
	if err := f.pool.QueryRow(context.Background(), `SELECT created_by FROM whitetower.agents WHERE id = $1`, agent).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return auth.Principal{ID: id.String(), Kind: auth.Human, Name: "Olivia Owner", Roles: []string{"owner"}}
}

// own makes the person the agent's primary owner or a delegate, whose
// assignment has ended when ended is set, as plan P1-04 records them.
func (f *fixture) own(t *testing.T, agent uuid.UUID, p auth.Principal, role string, ended bool) {
	t.Helper()
	var endedAt *time.Time
	var reason *string
	if ended {
		endedAt, reason = new(epoch), new("Moved on.")
	}
	if err := f.exec(t, `INSERT INTO whitetower.agent_owners (id, agent_id, principal_id, role, assigned_by, ended_at, end_reason)
		VALUES ($1, $2, $3, $4, $3, $5, $6)`, uuid.New(), agent, uuid.MustParse(p.ID), role, endedAt, reason); err != nil {
		t.Fatal(err)
	}
}

// refusedByTheDatabase fails the test unless the statement fails.
func refusedByTheDatabase(t *testing.T, f *fixture, name, sql string, args ...any) {
	t.Helper()
	var pgErr *pgconn.PgError
	if err := f.exec(t, sql, args...); !errors.As(err, &pgErr) {
		t.Errorf("%s: got %v, want refused", name, err)
	}
}

// The database keeps the rules of enablement even if the core broke them: a
// request is decided once, by a person with no part in the agent, and an
// entry is enabled only from an approved request that names it.
//
// Security test ST-81: Nobody approves their own request to enable tooling, directly in the database
func TestTheDatabaseKeepsTheRulesOfEnablement(t *testing.T) {
	f := approved(t)
	olivia, dave := f.creator(t, f.agent), f.person(t, "Dave Delegate", "owner", "advisory")
	former, steve := f.person(t, "Fred Former", "advisory"), f.person(t, "Steve Steering", "steering")
	f.own(t, f.agent, olivia, "primary", false)
	f.own(t, f.agent, dave, "delegate", false)
	f.own(t, f.agent, former, "delegate", true)
	sa := f.serviceAccount(t, "advisory")
	issue, web, read := f.tool(t, "githubcopilot/create_issue").ID, f.tool(t, "provider.openai/web_search").ID, f.tool(t, "acme-files/read_file").ID
	gpt, gh := f.model(t, "openai/gpt-4o").ID, mustServerID(t, f, "githubcopilot")
	adam, dan := uuid.MustParse(f.adam.ID), uuid.MustParse(dave.ID)
	request := func(entry string, id uuid.UUID, by uuid.UUID) uuid.UUID {
		t.Helper()
		r := uuid.New()
		if err := f.exec(t, `INSERT INTO whitetower.tooling_requests (id, agent_id, `+entry+`, reason, requested_by, requested_at, status)
			VALUES ($1, $2, $3, 'Needed.', $4, $5, 'pending')`, r, f.agent, id, by, epoch); err != nil {
			t.Fatal(err)
		}
		return r
	}
	byDave := request("tool_id", issue, dan)
	toServer := request("server_id", gh, dan)

	for _, tt := range []struct {
		name, sql string
		args      []any
	}{
		{"a request made decided", `INSERT INTO whitetower.tooling_requests (id, agent_id, model_id, reason, requested_by, requested_at, status, decided_by, decided_at)
			VALUES ($1, $2, $3, 'Needed.', $4, now(), 'approved', $5, now())`, []any{uuid.New(), f.agent, gpt, dan, adam}},
		{"a request made by a service account", `INSERT INTO whitetower.tooling_requests (id, agent_id, model_id, reason, requested_by, requested_at, status)
			VALUES ($1, $2, $3, 'Needed.', $4, now(), 'pending')`, []any{uuid.New(), f.agent, gpt, uuid.MustParse(sa.ID)}},
		{"a request that names two entries", `INSERT INTO whitetower.tooling_requests (id, agent_id, tool_id, model_id, reason, requested_by, requested_at, status)
			VALUES ($1, $2, $3, $4, 'Needed.', $5, now(), 'pending')`, []any{uuid.New(), f.agent, web, gpt, dan}},
		{"a request without a reason", `INSERT INTO whitetower.tooling_requests (id, agent_id, model_id, reason, requested_by, requested_at, status)
			VALUES ($1, $2, $3, '', $4, now(), 'pending')`, []any{uuid.New(), f.agent, gpt, dan}},
		{"a second pending request for an entry", `INSERT INTO whitetower.tooling_requests (id, agent_id, tool_id, reason, requested_by, requested_at, status)
			VALUES ($1, $2, $3, 'Again.', $4, now(), 'pending')`, []any{uuid.New(), f.agent, issue, adam}},
		{"an approval by the requester", `UPDATE whitetower.tooling_requests SET status = 'approved', decided_by = requested_by, decided_at = now() WHERE id = $1`, []any{byDave}},
		{"an approval by the primary owner", `UPDATE whitetower.tooling_requests SET status = 'approved', decided_by = $2, decided_at = now() WHERE id = $1`, []any{toServer, uuid.MustParse(olivia.ID)}},
		{"an approval by a former delegate", `UPDATE whitetower.tooling_requests SET status = 'approved', decided_by = $2, decided_at = now() WHERE id = $1`, []any{byDave, uuid.MustParse(former.ID)}},
		{"an approval by a service account", `UPDATE whitetower.tooling_requests SET status = 'approved', decided_by = $2, decided_at = now() WHERE id = $1`, []any{byDave, uuid.MustParse(sa.ID)}},
		{"a decision without its decider", `UPDATE whitetower.tooling_requests SET status = 'declined', comment = 'No.' WHERE id = $1`, []any{byDave}},
		{"a decline without its reason", `UPDATE whitetower.tooling_requests SET status = 'declined', decided_by = $2, decided_at = now() WHERE id = $1`, []any{byDave, adam}},
		{"a request whose reason changes", `UPDATE whitetower.tooling_requests SET reason = 'Other.' WHERE id = $1`, []any{byDave}},
		{"a request deleted", `DELETE FROM whitetower.tooling_requests WHERE id = $1`, []any{byDave}},
		{"a tool of another server recorded with a request", `INSERT INTO whitetower.tooling_request_tools VALUES ($1, $2)`, []any{toServer, read}},
		{"a tool recorded with a request that names a tool", `INSERT INTO whitetower.tooling_request_tools VALUES ($1, $2)`, []any{byDave, issue}},
		{
			"an entry enabled from a pending request", `INSERT INTO whitetower.agent_tooling (id, agent_id, tool_id, request_id, enabled_at) VALUES ($1, $2, $3, $4, now())`,
			[]any{uuid.New(), f.agent, issue, byDave},
		},
	} {
		refusedByTheDatabase(t, f, tt.name, tt.sql, tt.args...)
	}

	// What the rules let through: Adam, who has no part in the agent,
	// approves Dave's request, and the tool is enabled from it.
	if err := f.exec(t, `UPDATE whitetower.tooling_requests SET status = 'approved', decided_by = $2, decided_at = now() WHERE id = $1`, byDave, adam); err != nil {
		t.Fatal(err)
	}
	enabled := uuid.New()
	if err := f.exec(t, `INSERT INTO whitetower.agent_tooling (id, agent_id, tool_id, request_id, enabled_at) VALUES ($1, $2, $3, $4, $5)`,
		enabled, f.agent, issue, byDave, epoch); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, sql string
		args      []any
	}{
		{"a decided request decided again", `UPDATE whitetower.tooling_requests SET status = 'declined', comment = 'No.' WHERE id = $1`, []any{byDave}},
		{
			"an entry that the request does not name", `INSERT INTO whitetower.agent_tooling (id, agent_id, model_id, request_id, enabled_at) VALUES ($1, $2, $3, $4, now())`,
			[]any{uuid.New(), f.agent, gpt, byDave},
		},
		{
			"an entry enabled for another agent", `INSERT INTO whitetower.agent_tooling (id, agent_id, tool_id, request_id, enabled_at) VALUES ($1, $2, $3, $4, now())`,
			[]any{uuid.New(), f.other, issue, byDave},
		},
		{
			"an entry enabled twice", `INSERT INTO whitetower.agent_tooling (id, agent_id, tool_id, request_id, enabled_at) VALUES ($1, $2, $3, $4, now())`,
			[]any{uuid.New(), f.agent, issue, byDave},
		},
		{"an entry enabled disabled", `INSERT INTO whitetower.agent_tooling (id, agent_id, tool_id, request_id, enabled_at, disabled_by, disabled_at, disable_reason)
			VALUES ($1, $2, $3, $4, now(), $5, now(), 'No.')`, []any{uuid.New(), f.other, issue, byDave, adam}},
		{"an enablement that changes its entry", `UPDATE whitetower.agent_tooling SET tool_id = $2 WHERE id = $1`, []any{enabled, web}},
		{"a disable without a reason", `UPDATE whitetower.agent_tooling SET disabled_by = $2, disabled_at = now() WHERE id = $1`, []any{enabled, adam}},
		{"an enablement deleted", `DELETE FROM whitetower.agent_tooling WHERE id = $1`, []any{enabled}},
		{"a tool recorded with a decided request", `INSERT INTO whitetower.tooling_request_tools VALUES ($1, $2)`, []any{byDave, issue}},
	} {
		refusedByTheDatabase(t, f, tt.name, tt.sql, tt.args...)
	}

	// A disable sticks: the row is never enabled again, and a request made
	// before the disable enables nothing.
	if err := f.exec(t, `UPDATE whitetower.agent_tooling SET disabled_by = $2, disabled_at = $3, disable_reason = 'Unused.', last_used_at = $3 WHERE id = $1`,
		enabled, adam, epoch.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := f.exec(t, `INSERT INTO whitetower.tooling_request_tools VALUES ($1, $2)`, toServer, issue); err != nil {
		t.Fatal(err)
	}
	if err := f.exec(t, `UPDATE whitetower.tooling_requests SET status = 'approved', decided_by = $2, decided_at = now() WHERE id = $1`, toServer, adam); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, sql string
		args      []any
	}{
		{"a disabled enablement enabled again", `UPDATE whitetower.agent_tooling SET disabled_by = NULL, disabled_at = NULL, disable_reason = NULL WHERE id = $1`, []any{enabled}},
		{"a disable whose reason changes", `UPDATE whitetower.agent_tooling SET disable_reason = 'Other.' WHERE id = $1`, []any{enabled}},
		{
			"an entry enabled by a request made before it was disabled", `INSERT INTO whitetower.agent_tooling (id, agent_id, tool_id, request_id, enabled_at) VALUES ($1, $2, $3, $4, now())`,
			[]any{uuid.New(), f.agent, issue, toServer},
		},
	} {
		refusedByTheDatabase(t, f, tt.name, tt.sql, tt.args...)
	}

	// A request for the model, approved by Steve, who has no part in the
	// agent, enables nothing for a retired agent, nor anything that is not
	// approved.
	toModel := request("model_id", gpt, dan)
	if err := f.exec(t, `UPDATE whitetower.tooling_requests SET status = 'approved', decided_by = $2, decided_at = now() WHERE id = $1`, toModel, uuid.MustParse(steve.ID)); err != nil {
		t.Fatal(err)
	}
	if err := f.exec(t, `UPDATE whitetower.agents SET lifecycle_state = 'retired', retired_at = now() WHERE id = $1`, f.agent); err != nil {
		t.Fatal(err)
	}
	refusedByTheDatabase(t, f, "an entry enabled for a retired agent", `INSERT INTO whitetower.agent_tooling (id, agent_id, model_id, request_id, enabled_at) VALUES ($1, $2, $3, $4, now())`,
		uuid.New(), f.agent, gpt, toModel)
	if err := f.exec(t, `UPDATE whitetower.agents SET lifecycle_state = 'draft', retired_at = NULL WHERE id = $1`, f.agent); err != nil {
		t.Fatal(err)
	}
	if err := f.exec(t, `INSERT INTO whitetower.agent_tooling (id, agent_id, model_id, request_id, enabled_at) VALUES ($1, $2, $3, $4, now())`,
		uuid.New(), f.agent, gpt, toModel); err != nil {
		t.Fatalf("an enablement that the rules allow: %v", err)
	}
	llama := f.model(t, "gpu-01/llama3.1-8b").ID
	toLlama := request("model_id", llama, dan)
	refusedByTheDatabase(t, f, "an approval by a delegate", `UPDATE whitetower.tooling_requests SET status = 'approved', decided_by = $2, decided_at = now() WHERE id = $1`, toLlama, dan)
	if err := f.exec(t, `UPDATE whitetower.tooling_requests SET status = 'approved', decided_by = $2, decided_at = now() WHERE id = $1`, toLlama, adam); err != nil {
		t.Fatal(err)
	}
	refusedByTheDatabase(t, f, "a model that is not approved", `INSERT INTO whitetower.agent_tooling (id, agent_id, model_id, request_id, enabled_at) VALUES ($1, $2, $3, $4, now())`,
		uuid.New(), f.agent, llama, toLlama)

	// Whoever created an agent and its use case approves nothing for it,
	// although they never owned it.
	toOther := uuid.New()
	if err := f.exec(t, `INSERT INTO whitetower.tooling_requests (id, agent_id, model_id, reason, requested_by, requested_at, status)
		VALUES ($1, $2, $3, 'Needed.', $4, now(), 'pending')`, toOther, f.other, gpt, adam); err != nil {
		t.Fatal(err)
	}
	refusedByTheDatabase(t, f, "an approval by the agent's creator", `UPDATE whitetower.tooling_requests SET status = 'approved', decided_by = $2, decided_at = now() WHERE id = $1`,
		toOther, uuid.MustParse(f.creator(t, f.other).ID))

	// Only a person declares an agent's tooling, and an observation has one
	// source.
	refusedByTheDatabase(t, f, "a declaration by a service account", `INSERT INTO whitetower.tooling_declarations (agent_id, declaration, declared_by, declared_at, version)
		VALUES ($1, '{}', $2, now(), 1)`, f.agent, uuid.MustParse(sa.ID))
	refusedByTheDatabase(t, f, "an observation of no source", `INSERT INTO whitetower.tooling_observations (id, agent_id, tool_id, first_seen_at, last_seen_at)
		VALUES ($1, $2, $3, now(), now())`, uuid.New(), f.agent, issue)
	refusedByTheDatabase(t, f, "a declared observation with an origin", `INSERT INTO whitetower.tooling_observations (id, agent_id, tool_id, declared_by, origin, first_seen_at, last_seen_at)
		VALUES ($1, $2, $3, $4, 'agent', now(), now())`, uuid.New(), f.agent, issue, adam)
	if err := f.exec(t, `INSERT INTO whitetower.tooling_declarations (agent_id, declaration, declared_by, declared_at, version) VALUES ($1, '{}', $2, now(), 1)`,
		f.agent, adam); err != nil {
		t.Fatalf("a person's declaration: %v", err)
	}
}
