package catalog_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/catalog"
	"github.com/J466Y/WhiteTower/internal/tooling"
)

// definition returns a function's definition, as ReportDefinitions carries
// it, and the hash that the core computes of it.
func definition(t *testing.T, name, schema string) (catalog.ReportedDefinition, string) {
	t.Helper()
	d, err := tooling.ReportedDefinition(name, nil, nil, []byte(schema), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return catalog.ReportedDefinition{Name: name, InputSchema: []byte(schema)}, d.SHA256
}

// stored reports whether the core stores a definition under the hash given.
func (f *fixture) stored(t *testing.T, hash string) bool {
	t.Helper()
	_, err := f.cat.Definition(context.Background(), hash)
	return err == nil
}

// A definition is stored only when a current report of the calling instance
// names its hash for a tool of its name, recorded within the agent's bound;
// the others are refused on their own, by the hash the core recomputes.
func TestADefinitionIsStoredOnlyWhenTheInstancesReportsNameIt(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	email, emailHash := definition(t, "send_email", `{"properties":{"count":{"maximum":18446744073709551615,"type":"integer"}},"type":"object"}`)
	post, postHash := definition(t, "post_message", `{"type":"object"}`)
	other, otherHash := definition(t, "send_email", `{"type":"string"}`)
	left, leftHash := definition(t, "left_out", `{"type":"object"}`)
	f.bound(t, `{"servers": 256, "tools": 4096, "models": 256, "definitions": 2, "digests": 4096}`)
	// The agent's report names post_message's definition for a tool of
	// another name, and the other agent's brings more new definitions than
	// its bound, which leaves them out.
	f.record(t, f.agent, catalog.Report{Tools: []catalog.ReportedTool{
		{Kind: "function", Origin: "agent", Name: "send_email", Definition: emailHash},
		{Kind: "function", Origin: "agent", Name: "alias", Definition: postHash},
	}})
	if got := f.report(t, f.other, catalog.Report{Tools: []catalog.ReportedTool{
		{Kind: "function", Origin: "agent", Name: "left_out", Definition: leftHash},
		{Kind: "function", Origin: "agent", Name: "x", Definition: sha("x")},
		{Kind: "function", Origin: "agent", Name: "y", Definition: sha("y")},
	}}); got.LeftOut.Definitions != 3 {
		t.Fatalf("the other agent's report %+v", got)
	}

	// Another instance, whose reports name none of them, has every one
	// refused.
	stranger := catalog.ReportCaller{Instance: f.instance(t), Agents: f.caller.Agents}
	refused, err := f.cat.RecordDefinitions(ctx, stranger, []catalog.ReportedDefinition{email})
	if err != nil || !slices.Equal(refused, []string{emailHash}) || f.stored(t, emailHash) {
		t.Fatalf("a definition from another instance: %v %v", refused, err)
	}
	// The instance's own call stores what its reports name, and refuses on
	// their own a definition that no report names, one whose name is not
	// that of the tool its hash was reported for, and one that a report left
	// out beyond the bound.
	refused, err = f.cat.RecordDefinitions(ctx, f.caller, []catalog.ReportedDefinition{email, other, post, left, email})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{otherHash, postHash, leftHash}; !slices.Equal(refused, want) {
		t.Errorf("refused %v, want %v", refused, want)
	}
	if !f.stored(t, emailHash) || f.stored(t, otherHash) || f.stored(t, postHash) || f.stored(t, leftHash) {
		t.Error("the core stored what it should have refused, or refused what it should have stored")
	}
	// The stored bytes are the canonical JSON, the integer written exactly.
	stored, err := f.cat.Definition(ctx, emailHash)
	if err != nil || string(stored) != `{"inputSchema":{"properties":{"count":{"maximum":18446744073709551615,"type":"integer"}},"type":"object"},"name":"send_email"}` {
		t.Errorf("stored %s %v", stored, err)
	}
	if again, err := f.cat.RecordDefinitions(ctx, f.caller, []catalog.ReportedDefinition{email}); err != nil || len(again) != 0 {
		t.Errorf("a definition sent again: %v %v", again, err)
	}

	// A definition that the instance's report names only for an agent
	// outside the caller's scope is refused; with the agent in scope, it is
	// stored.
	f.bound(t, `{"servers": 256, "tools": 4096, "models": 256, "definitions": 4096, "digests": 4096}`)
	f.record(t, f.agent, catalog.Report{Tools: []catalog.ReportedTool{{Kind: "function", Origin: "agent", Name: "send_email", Definition: otherHash}}})
	narrowed := catalog.ReportCaller{Instance: f.caller.Instance, Agents: []uuid.UUID{f.other}}
	if refused, err := f.cat.RecordDefinitions(ctx, narrowed, []catalog.ReportedDefinition{other}); err != nil || !slices.Equal(refused, []string{otherHash}) {
		t.Errorf("a definition that only an agent outside the scope names: %v %v", refused, err)
	}
	if refused, err := f.cat.RecordDefinitions(ctx, f.caller, []catalog.ReportedDefinition{other}); err != nil || len(refused) != 0 || !f.stored(t, otherHash) {
		t.Errorf("a definition that the instance's new report names: %v %v", refused, err)
	}
}

func TestReportDefinitionsIsRateLimited(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	opts := f.opts
	opts.DefinitionLimiter = nil
	limited := catalog.New(opts)
	for i := range 10 {
		if _, err := limited.RecordDefinitions(ctx, f.caller, nil); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	_, err := limited.RecordDefinitions(ctx, f.caller, nil)
	refused(t, err, catalog.Exhausted)
	other := catalog.ReportCaller{Instance: f.instance(t), Agents: f.caller.Agents}
	if _, err := limited.RecordDefinitions(ctx, other, nil); err != nil {
		t.Errorf("another instance: %v", err)
	}
	f.clk.Advance(time.Second)
	if _, err := limited.RecordDefinitions(ctx, f.caller, nil); err != nil {
		t.Errorf("a call a second later: %v", err)
	}
}
