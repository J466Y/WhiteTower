package catalog_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/catalog"
)

// reviewItems counts the open catalog_review items of the advisory
// committee's inbox, in all and about the subject given.
func (f *fixture) reviewItems(t *testing.T, subject uuid.UUID) (all, about int) {
	t.Helper()
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*), count(*) FILTER (WHERE subject_id = $1)
		FROM whitetower.inbox_items WHERE kind = 'catalog_review' AND role = 'advisory' AND resolved_at IS NULL`, subject).Scan(&all, &about); err != nil {
		t.Fatal(err)
	}
	return all, about
}

// itemAgent returns the agent of the open item about the subject, or the
// empty string when it has none.
func (f *fixture) itemAgent(t *testing.T, subject uuid.UUID) string {
	t.Helper()
	var agent string
	if err := f.pool.QueryRow(context.Background(), `SELECT coalesce(agent_id::text, '') FROM whitetower.inbox_items
		WHERE subject_id = $1 AND resolved_at IS NULL`, subject).Scan(&agent); err != nil {
		t.Fatal(err)
	}
	return agent
}

// ownTool returns the agent's own tool with this key.
func (f *fixture) ownTool(t *testing.T, agent uuid.UUID, key string) catalog.Tool {
	t.Helper()
	tools, _, err := f.cat.ListTools(context.Background(), catalog.ToolFilter{Filter: catalog.Filter{Key: key}, Agent: &agent}, nil, 2)
	if err != nil || len(tools) != 1 {
		t.Fatalf("own tool %s: %+v %v", key, tools, err)
	}
	return tools[0]
}

// Each entry that waits for review has one item in the advisory committee's
// inbox, which a report adds and a decision takes out once nothing of the
// entry waits.
func TestWhatWaitsForReviewWaitsInTheAdvisoryInbox(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.record(t, f.agent, fullReport())
	issue := f.tool(t, "githubcopilot/create_issue")
	if all, about := f.reviewItems(t, issue.ID); all != 8 || about != 1 {
		t.Fatalf("%d items, %d about the tool; want 8 and 1", all, about)
	}
	var subjectType string
	if err := f.pool.QueryRow(ctx, `SELECT subject_type FROM whitetower.inbox_items WHERE subject_id = $1`, issue.ID).Scan(&subjectType); err != nil || subjectType != "catalog_tool" {
		t.Fatalf("the tool's item is about %q: %v", subjectType, err)
	}
	// An entry that belongs to no agent has no agent in the inbox; an agent's
	// own tool has its agent.
	if agent := f.itemAgent(t, issue.ID); agent != "" {
		t.Errorf("the item of the server's tool names the agent %s", agent)
	}
	if agent := f.itemAgent(t, f.ownTool(t, f.agent, "agent/send_email").ID); agent != f.agent.String() {
		t.Errorf("the item of the agent's own tool names the agent %q, want %s", agent, f.agent)
	}
	// A report of what waits already adds no item: only the other agent's own
	// tool is new.
	f.record(t, f.other, fullReport())
	if all, _ := f.reviewItems(t, issue.ID); all != 9 {
		t.Fatalf("%d items after a second report, want 9", all)
	}

	// Approving the server with its tool takes both out.
	f.approveIssue(t, []byte(`{"name":"create_issue"}`))
	gh := mustServerID(t, f, "githubcopilot")
	if all, about := f.reviewItems(t, issue.ID); all != 7 || about != 0 {
		t.Fatalf("%d items, %d about the approved tool; want 7 and 0", all, about)
	}
	if _, about := f.reviewItems(t, gh); about != 0 {
		t.Fatal("the approved server's item stays")
	}
	// A new definition of the approved tool waits, with a new item, until a
	// reviewer declines it.
	changed := `{"description":"Files an issue.","name":"create_issue"}`
	f.record(t, f.agent, catalog.Report{
		Servers: []catalog.ReportedServer{{Reference: github, Transport: "http", Origin: "agent"}},
		Tools:   []catalog.ReportedTool{{Kind: "mcp", Origin: "agent", Server: new(0), Name: "create_issue", Definition: sha(changed)}},
	})
	if _, about := f.reviewItems(t, issue.ID); about != 1 {
		t.Fatal("no item for the new definition")
	}
	issue = f.tool(t, "githubcopilot/create_issue")
	if _, err := f.cat.DeclineTool(ctx, f.adam, issue.ID, issue.Version, sha(changed), "Not reviewed."); err != nil {
		t.Fatal(err)
	}
	if _, about := f.reviewItems(t, issue.ID); about != 0 {
		t.Fatal("the declined definition's item stays")
	}

	// A model approved with one of the digests that wait leaves the inbox; a
	// model declined, and everything an agent brought, too.
	llama, gpt := f.model(t, "gpu-01/llama3.1-8b"), f.model(t, "openai/gpt-4o")
	if _, err := f.cat.ApproveModel(ctx, f.adam, llama.ID, llama.Version, "46e0c10c"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.cat.DeclineModel(ctx, f.adam, gpt.ID, gpt.Version, "", "Not needed."); err != nil {
		t.Fatal(err)
	}
	if all, _ := f.reviewItems(t, gpt.ID); all != 5 {
		t.Fatalf("%d items after the models' decisions, want 5", all)
	}
	if _, err := f.cat.DeclinePendingFrom(ctx, f.adam, f.agent, "Floods the queue."); err != nil {
		t.Fatal(err)
	}
	// What the other agent brought stays: its own tool.
	others := f.ownTool(t, f.other, "agent/send_email")
	if all, about := f.reviewItems(t, others.ID); all != 1 || about != 1 {
		t.Fatalf("%d items, %d about the other agent's own tool; want 1 and 1", all, about)
	}

	// What was declined does not come back with a report; a new digest of a
	// declined model does.
	f.record(t, f.agent, fullReport())
	if all, _ := f.reviewItems(t, gpt.ID); all != 1 {
		t.Fatalf("%d items after a report of what was declined, want 1", all)
	}
	f.record(t, f.agent, catalog.Report{Models: []catalog.ReportedModel{{Provider: "openai", Endpoint: "https://api.openai.com/v1", Name: "gpt-4o", Digest: "ffff"}}})
	if all, about := f.reviewItems(t, gpt.ID); all != 2 || about != 1 {
		t.Fatalf("%d items, %d about the model with a new digest; want 2 and 1", all, about)
	}
}
