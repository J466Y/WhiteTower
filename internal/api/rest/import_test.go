package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/api/rest/gen"
	"github.com/J466Y/WhiteTower/internal/api/rest/problem"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
)

// importAgentYAML is an agent of an import's file, with extra members.
func importAgentYAML(slug string, useCase uuid.UUID, extra ...string) string {
	lines := []string{
		"  - slug: " + slug,
		"    name: Invoice triage",
		"    description: Sorts the invoices that suppliers send.",
		"    kind: in_house",
		"    framework: langgraph",
		"    deploymentLocation: eu-west-1",
		"    environments: [production]",
		"    riskTier: high",
		"    dataCategories: [financial_data]",
		"    useCaseId: " + useCase.String(),
	}
	for _, e := range extra {
		lines = append(lines, "    "+e)
	}
	return strings.Join(lines, "\n") + "\n"
}

// yamlBody is the header of a file sent to importAgents, or of a manifest.
var yamlBody = http.Header{"Content-Type": []string{"application/yaml"}}

// importResultOf decodes the answer of an import, with the members of
// AgentImportResult only.
func importResultOf(t *testing.T, res result) gen.AgentImportResult {
	t.Helper()
	if res.status != http.StatusOK {
		t.Fatalf("importAgents: %d %s", res.status, res.body)
	}
	dec := json.NewDecoder(bytes.NewReader(res.body))
	dec.DisallowUnknownFields()
	var out gen.AgentImportResult
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("importAgents: %v: %s", err, res.body)
	}
	return out
}

// An import through the API: each agent's outcome with the members of its
// answer, a dry run that names no one, and each refusal as its problem.
func TestTheImportThroughTheAPI(t *testing.T) {
	opts, pool := inventoryStore(t, map[string]string{olivia: "Olivia Owner", otto: "Otto Owner"})
	send := sender(Handler(opts))
	if _, err := pool.Exec(context.Background(), `UPDATE whitetower.principals SET email = 'otto@example.org' WHERE id = $1`, uuid.MustParse(otto)); err != nil {
		t.Fatal(err)
	}
	var uc gen.UseCase
	if res := send(http.MethodPost, "/use-cases", olivia, useCaseJSON, nil); json.Unmarshal(res.body, &uc) != nil {
		t.Fatalf("createUseCase: %d %s", res.status, res.body)
	}
	missing := uuid.Must(uuid.NewV7())
	file := "version: 1\nagents:\n" + importAgentYAML("invoice-triage", uc.Id) +
		importAgentYAML("contract-review", uc.Id, "ownerEmail: otto@example.org") + importAgentYAML("expense-check", missing)

	dry := importResultOf(t, call(Handler(opts), http.MethodPost, BasePath+"/agents/import?dryRun=true", olivia, yamlBody, strings.NewReader(file)))
	if !dry.DryRun || len(dry.Agents) != 3 || dry.Agents[0].Outcome != gen.AgentImportOutcomeOutcomeCreated || dry.Agents[0].Id != nil ||
		dry.Agents[1].Transfer == nil || dry.Agents[1].Transfer.Outcome != gen.AgentImportTransferOutcomeOffered || dry.Agents[1].Transfer.Id != nil {
		t.Errorf("the dry run: %+v", dry)
	}

	got := importResultOf(t, call(Handler(opts), http.MethodPost, BasePath+"/agents/import", olivia, yamlBody, strings.NewReader(file)))
	if got.DryRun || len(got.Agents) != 3 {
		t.Fatalf("the import: %+v", got)
	}
	triage, review, expense := got.Agents[0], got.Agents[1], got.Agents[2]
	if triage.Slug != "invoice-triage" || triage.Outcome != gen.AgentImportOutcomeOutcomeCreated || triage.Id == nil ||
		triage.Transfer != nil || triage.Problem != nil || triage.Changed != nil {
		t.Errorf("invoice-triage: %+v", triage)
	}
	if review.Transfer == nil || review.Transfer.Outcome != gen.AgentImportTransferOutcomeOffered || review.Transfer.Id == nil {
		t.Errorf("contract-review: %+v", review)
	}
	if expense.Outcome != gen.AgentImportOutcomeOutcomeRefused || expense.Id != nil || expense.Problem == nil ||
		expense.Problem.Code != string(problem.BadRequest) || expense.Problem.Detail != "no use case has the ID "+missing.String() {
		t.Errorf("expense-check: %+v", expense)
	}
	var agent gen.Agent
	if res := send(http.MethodGet, "/agents/"+review.Id.String(), olivia, "", nil); json.Unmarshal(res.body, &agent) != nil ||
		agent.Source != gen.AgentSourceImported || agent.PendingOwnershipTransfer == nil || agent.PendingOwnershipTransfer.Id != *review.Transfer.Id {
		t.Errorf("the imported agent: %s", res.body)
	}

	// An agent that the file changes says which members changed.
	renamed := strings.Replace(importAgentYAML("invoice-triage", uc.Id), "name: Invoice triage", "name: Invoice sorting", 1)
	again := importResultOf(t, send(http.MethodPost, "/agents/import", olivia, "version: 1\nagents:\n"+renamed, yamlBody))
	if a := again.Agents[0]; a.Outcome != gen.AgentImportOutcomeOutcomeUpdated || a.Changed == nil || len(*a.Changed) != 1 || (*a.Changed)[0] != "name" {
		t.Errorf("the update: %+v", a)
	}
}

// Security test ST-91: An import refuses what the reader refuses, a file
// beyond its bounds and a body that is not YAML, as bad_request, and whoever
// may not propose agents is refused before anything is read.
func TestTheImportsProblems(t *testing.T) {
	opts := inventoryOptions(t, map[string]string{olivia: "Olivia Owner"})
	h := Handler(opts)
	send := func(as, body string, header http.Header) result {
		return call(h, http.MethodPost, BasePath+"/agents/import", as, header, strings.NewReader(body))
	}
	p := problemOf(t, send(olivia, "version: 1\nagents: []\n", http.Header{"Content-Type": []string{"application/json"}}), problem.BadRequest)
	if p.Detail != "the file must be sent as application/yaml" {
		t.Errorf("another type: %q", p.Detail)
	}
	p = problemOf(t, send(olivia, "version: 1\nagents:\n  - &x\n    slug: a\n", yamlBody), problem.BadRequest)
	if p.Detail != "agent 1, line 3: an anchor" {
		t.Errorf("an anchor: %q", p.Detail)
	}
	p = problemOf(t, send(olivia, "version: 1\nagents:\n  - s3cr3t: x\n", yamlBody), problem.BadRequest)
	if p.Detail != "agent 1, line 3: a member that the format does not know" {
		t.Errorf("an unknown member: %q", p.Detail)
	}
	p = problemOf(t, send(olivia, "#"+strings.Repeat("x", 1<<20), yamlBody), problem.BadRequest)
	if p.Detail != "the file is larger than 1 MiB" {
		t.Errorf("a large file: %q", p.Detail)
	}
	// The user role may not propose agents: the operation refuses them
	// before its body is read.
	userOpts := opts
	userOpts.Authenticator = fixedAuthenticator{auth.Principal{ID: olivia, Kind: auth.Human, Roles: []string{"user"}}}
	problemOf(t, call(Handler(userOpts), http.MethodPost, BasePath+"/agents/import", "", yamlBody, strings.NewReader("version: 1\n")), problem.Forbidden)
}

// reauthenticator authenticates a request as its principal, and every later
// authentication of it as again answers.
type reauthenticator struct {
	p     auth.Principal
	mu    sync.Mutex
	calls int
	again func() (*auth.Principal, error)
}

func (a *reauthenticator) Authenticate(*http.Request) (*auth.Principal, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if a.calls == 1 {
		p := a.p
		return &p, nil
	}
	return a.again()
}

// Security test ST-91: An import checks its request again before its first
// agent, and stops, having imported nothing more, once a new request would be
// refused: a session revoked during the import, or a token whose scopes no
// longer allow the operation.
func TestAnImportStopsOnceANewRequestWouldBeRefused(t *testing.T) {
	opts, pool := inventoryStore(t, map[string]string{olivia: "Olivia Owner"})
	var uc gen.UseCase
	if res := sender(Handler(opts))(http.MethodPost, "/use-cases", olivia, useCaseJSON, nil); json.Unmarshal(res.body, &uc) != nil {
		t.Fatalf("createUseCase: %d %s", res.status, res.body)
	}
	owner := auth.Principal{ID: olivia, Kind: auth.Human, Name: "Olivia Owner", Roles: []string{"owner"}}
	scoped := owner
	scoped.Scopes = []string{"inventory.view"}
	someoneElse := owner
	someoneElse.ID = otto
	for _, c := range []struct {
		name  string
		again func() (*auth.Principal, error)
		code  problem.Code
	}{
		{"a revoked session", func() (*auth.Principal, error) { return nil, errors.New("the session was revoked") }, problem.Unauthenticated},
		{"a credential that names someone else", func() (*auth.Principal, error) { return &someoneElse, nil }, problem.Unauthenticated},
		{"a token whose scopes no longer allow the import", func() (*auth.Principal, error) { return &scoped, nil }, problem.Forbidden},
	} {
		t.Run(c.name, func(t *testing.T) {
			authenticator := &reauthenticator{p: owner, again: c.again}
			stopped := opts
			stopped.Authenticator = authenticator
			file := "version: 1\nagents:\n" + importAgentYAML("invoice-triage", uc.Id)
			problemOf(t, call(Handler(stopped), http.MethodPost, BasePath+"/agents/import", "", yamlBody, strings.NewReader(file)), c.code)
			if authenticator.calls != 2 {
				t.Errorf("the request was authenticated %d times, want 2", authenticator.calls)
			}
			var n int
			if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM whitetower.agents`).Scan(&n); err != nil || n != 0 {
				t.Errorf("%d agents imported, %v", n, err)
			}
		})
	}
}
