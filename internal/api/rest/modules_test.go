package rest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/api/events"
	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/api/rest/gen"
	"github.com/J466Y/WhiteTower/internal/api/rest/problem"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/modules"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/clock/clocktest"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
)

// memberNames returns the names of the members of a JSON object.
func memberNames(t *testing.T, raw []byte) []string {
	t.Helper()
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		t.Fatal(err)
	}
	return slices.Sorted(maps.Keys(members))
}

// Modules, their manifests and their credentials through the API: what each
// answer carries, with only the members of the schema, how each refusal
// becomes a problem, and who may call each operation.
func TestModulesThroughTheAPI(t *testing.T) {
	opts, pool := inventoryStore(t, map[string]string{olivia: "Olivia Owner", omar: "Omar Operator"})
	ctx := context.Background()
	eventCatalog, err := audit.LoadCatalog(events.Files)
	if err != nil {
		t.Fatal(err)
	}
	clk := clocktest.New(time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC))
	writer := audit.NewWriter(eventCatalog, clk)
	bus := notify.NewMemory()
	opts.Credentials = agentid.New(agentid.Options{
		DB: pool, Clock: clk, Writer: writer, Authorizer: opts.Authorizer, Agents: opts.Inventory, Bus: bus, Logger: opts.Logger,
	})
	if opts.Modules, err = modules.New(modules.Options{
		DB: pool, Clock: clk, Writer: writer, Authorizer: opts.Authorizer, Catalog: eventCatalog,
		Credentials: agentid.NewRetirement(writer, bus, opts.Logger),
	}); err != nil {
		t.Fatal(err)
	}
	as := func(p auth.Principal) func(method, path, as, body string, header http.Header) result {
		o := opts
		o.Authenticator = fixedAuthenticator{p: p}
		return sender(Handler(o))
	}
	bot := uuid.Must(uuid.NewV7())
	if _, err := pool.Exec(ctx, `INSERT INTO whitetower.principals (id, kind, display_name, responsible_principal_id)
		VALUES ($1, 'service_account', 'Module bot', $2)`, bot, uuid.MustParse(omar)); err != nil {
		t.Fatal(err)
	}
	send := as(auth.Principal{ID: omar, Kind: auth.Human, Name: "Omar Operator", Roles: []string{"operator"}})
	asBot := as(auth.Principal{ID: bot.String(), Kind: auth.ServiceAccount, Name: "Module bot", Roles: []string{"operator"}})
	asOwner := sender(Handler(opts))
	raw, err := os.ReadFile("../../../api/manifest/examples/k8s-quarantine.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)

	res := send(http.MethodPost, "/modules", "", text, yamlBody)
	var reg gen.ModuleRegistration
	if res.status != http.StatusCreated || json.Unmarshal(res.body, &reg) != nil {
		t.Fatalf("registerModule: %d %s", res.status, res.body)
	}
	var parts map[string]json.RawMessage
	if err := json.Unmarshal(res.body, &parts); err != nil {
		t.Fatal(err)
	}
	if got, want := memberNames(t, parts["module"]), []string{"agents", "id", "identity", "registeredAt", "registeredBy", "slug", "status"}; !slices.Equal(got, want) {
		t.Errorf("the module's members %v, want %v", got, want)
	}
	if got, want := memberNames(t, parts["manifest"]), []string{
		"capabilities", "contractVersions", "displayName", "emits", "id", "moduleId", "sha256", "status", "uploadedAt", "uploadedBy", "vendor", "version",
	}; !slices.Equal(got, want) {
		t.Errorf("the manifest's members %v, want %v", got, want)
	}
	mod, man := reg.Module, reg.Manifest
	if mod.Slug != "k8s-quarantine" || mod.Identity != gen.ModuleIdentityModule || mod.Agents != gen.All ||
		mod.Status != gen.ModuleStatusPending || mod.RegisteredBy.Id == nil || mod.RegisteredBy.Id.String() != omar ||
		man.Status != gen.ModuleManifestStatusPending || man.Version != "0.1.0" || man.ModuleId != mod.Id ||
		!slices.Equal(man.Capabilities, []gen.ModuleManifestCapabilities{gen.RuntimeControl}) {
		t.Fatalf("registered %+v %+v", mod, man)
	}
	base := "/modules/" + mod.Id.String()

	// A refused manifest is a problem that names what is wrong, never what
	// the manifest holds.
	p := problemOf(t, send(http.MethodPost, "/modules", "", text, http.Header{"Content-Type": []string{"application/json"}}), problem.BadRequest)
	if p.Detail != "the manifest must be sent as application/yaml" {
		t.Errorf("a manifest sent as JSON: %q", p.Detail)
	}
	p = problemOf(t, send(http.MethodPost, "/modules", "", strings.Replace(text, "agents: all", "agents: s3cr3t", 1), yamlBody), problem.BadRequest)
	if !strings.Contains(p.Detail, "/spec/agents") || strings.Contains(p.Detail, "s3cr3t") {
		t.Errorf("an invalid manifest: %q", p.Detail)
	}
	problemOf(t, send(http.MethodPost, "/modules", "", text+"# "+strings.Repeat("x", 70000), yamlBody), problem.PayloadTooLarge)
	problemOf(t, send(http.MethodPost, "/modules", "", text, yamlBody), problem.Conflict)

	res = send(http.MethodPost, base+"/manifests/"+man.Id.String()+"/approve", "", "", nil)
	var approved gen.ModuleManifest
	if res.status != http.StatusOK || json.Unmarshal(res.body, &approved) != nil || approved.Status != gen.ModuleManifestStatusApproved ||
		approved.DecidedBy == nil || approved.DecidedBy.Id.String() != omar {
		t.Fatalf("approveModuleManifest: %d %s", res.status, res.body)
	}
	res = send(http.MethodGet, base, "", "", nil)
	var got gen.Module
	if res.status != http.StatusOK || json.Unmarshal(res.body, &got) != nil || got.Status != gen.ModuleStatusApproved || got.ApprovedAt == nil {
		t.Fatalf("getModule: %d %s", res.status, res.body)
	}
	res = send(http.MethodGet, base+"/manifests/"+man.Id.String(), "", "", nil)
	var full gen.ModuleManifest
	if res.status != http.StatusOK || json.Unmarshal(res.body, &full) != nil || full.Canonical == nil {
		t.Fatalf("getModuleManifest: %d %s", res.status, res.body)
	}
	if sum := sha256.Sum256([]byte(*full.Canonical)); hex.EncodeToString(sum[:]) != full.Sha256 {
		t.Errorf("the canonical JSON does not hash to %s", full.Sha256)
	}

	second := strings.Replace(text, "version: 0.1.0", "version: 0.2.0", 1)
	res = send(http.MethodPost, base+"/manifests", "", second, yamlBody)
	var uploaded gen.ModuleManifest
	if res.status != http.StatusCreated || json.Unmarshal(res.body, &uploaded) != nil || uploaded.Version != "0.2.0" {
		t.Fatalf("uploadModuleManifest: %d %s", res.status, res.body)
	}
	problemOf(t, send(http.MethodPost, base+"/manifests", "", second, yamlBody), problem.Conflict)
	problemOf(t, send(http.MethodPost, base+"/manifests/"+uploaded.Id.String()+"/retire", "", "", nil), problem.Conflict)
	res = send(http.MethodPost, base+"/manifests/"+uploaded.Id.String()+"/decline", "", "", nil)
	if res.status != http.StatusOK {
		t.Fatalf("declineModuleManifest: %d %s", res.status, res.body)
	}
	res = send(http.MethodGet, base+"/manifests?limit=1", "", "", nil)
	var page gen.ModuleManifestList
	if res.status != http.StatusOK || json.Unmarshal(res.body, &page) != nil || len(page.Manifests) != 1 ||
		page.Manifests[0].Id != uploaded.Id || page.NextCursor == nil || page.Manifests[0].Canonical != nil {
		t.Fatalf("listModuleManifests: %d %s", res.status, res.body)
	}
	res = send(http.MethodGet, base+"/manifests?limit=1&cursor="+*page.NextCursor, "", "", nil)
	var last gen.ModuleManifestList
	if res.status != http.StatusOK || json.Unmarshal(res.body, &last) != nil || len(last.Manifests) != 1 ||
		last.Manifests[0].Id != man.Id || last.NextCursor != nil {
		t.Fatalf("the second page: %d %s", res.status, res.body)
	}

	// The module's credentials: a service account revokes one, and only a
	// person rotates one.
	res = send(http.MethodPost, base+"/credentials", "", `{"jwk":`+credentialJWK(t)+`,"environment":"production"}`, nil)
	var cred gen.Credential
	if res.status != http.StatusCreated || json.Unmarshal(res.body, &cred) != nil {
		t.Fatalf("registerModuleCredential: %d %s", res.status, res.body)
	}
	res = send(http.MethodPost, base+"/credentials", "", `{"jwk":`+credentialJWK(t)+`,"environment":"non_production"}`, nil)
	var kept gen.Credential
	if res.status != http.StatusCreated || json.Unmarshal(res.body, &kept) != nil {
		t.Fatalf("registerModuleCredential: %d %s", res.status, res.body)
	}
	p = problemOf(t, asBot(http.MethodPost, base+"/credentials/"+kept.Thumbprint+"/rotate", "", `{"jwk":`+credentialJWK(t)+`}`, nil), problem.Forbidden)
	if p.Detail != "only a person may rotate a module's credentials: a service account may only revoke one" {
		t.Errorf("a service account rotates: %q", p.Detail)
	}
	if res := asBot(http.MethodPost, base+"/credentials/"+cred.Thumbprint+"/revoke", "", "", nil); res.status != http.StatusOK {
		t.Fatalf("revokeModuleCredential as a service account: %d %s", res.status, res.body)
	}
	res = send(http.MethodPost, base+"/credentials/"+kept.Thumbprint+"/rotate", "", `{"jwk":`+credentialJWK(t)+`}`, nil)
	var rotated gen.Credential
	if res.status != http.StatusCreated || json.Unmarshal(res.body, &rotated) != nil || rotated.Environment != gen.NonProduction {
		t.Fatalf("rotateModuleCredential: %d %s", res.status, res.body)
	}

	// Who may not call the operations of modules.
	problemOf(t, asOwner(http.MethodGet, "/modules", olivia, "", nil), problem.Forbidden)
	problemOf(t, asOwner(http.MethodGet, "/modules", "breakglass", "", nil), problem.Forbidden)
	problemOf(t, asBot(http.MethodPost, base+"/revoke", "", "", nil), problem.Forbidden)
	problemOf(t, asBot(http.MethodPost, "/modules", "", second, yamlBody), problem.Forbidden)
	problemOf(t, send(http.MethodGet, "/modules/"+uuid.NewString(), "", "", nil), problem.NotFound)
	problemOf(t, send(http.MethodGet, "/modules?status=bogus", "", "", nil), problem.BadRequest)

	res = send(http.MethodPost, base+"/revoke", "", "", nil)
	if res.status != http.StatusOK || json.Unmarshal(res.body, &got) != nil || got.Status != gen.ModuleStatusRevoked || got.RevokedBy == nil {
		t.Fatalf("revokeModule: %d %s", res.status, res.body)
	}
	res = asBot(http.MethodGet, "/modules?status=revoked", "", "", nil)
	var list gen.ModuleList
	if res.status != http.StatusOK || json.Unmarshal(res.body, &list) != nil || len(list.Modules) != 1 || list.Modules[0].Id != mod.Id {
		t.Fatalf("listModules as a service account: %d %s", res.status, res.body)
	}
	res = send(http.MethodGet, base+"/credentials", "", "", nil)
	var creds gen.CredentialList
	if res.status != http.StatusOK || json.Unmarshal(res.body, &creds) != nil || len(creds.Credentials) != 3 {
		t.Fatalf("listModuleCredentials: %d %s", res.status, res.body)
	}
	if r := creds.Credentials[0].RevocationReason; r == nil || *r != "module_revoked" {
		t.Errorf("the rotated credential after the revocation: %+v", creds.Credentials[0])
	}
	problemOf(t, send(http.MethodPost, base+"/revoke", "", "", nil), problem.Conflict)
	problemOf(t, send(http.MethodPost, base+"/credentials", "", `{"jwk":`+credentialJWK(t)+`,"environment":"production"}`, nil), problem.Conflict)
}
