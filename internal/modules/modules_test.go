package modules_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/api/events"
	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/modules"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/clock/clocktest"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/db/dbtest"
	"github.com/J466Y/WhiteTower/internal/platform/manifest"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
)

var epoch = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

// fixture is the registry on a database of its own, with the credentials of
// modules beside it, and people in the roles that matter to it.
type fixture struct {
	database *dbtest.Database
	pool     *db.DB
	clk      *clocktest.Fake
	opts     modules.Options
	mods     *modules.Modules
	creds    *agentid.Credentials
	// omar and opal are operators, who manage modules; olivia owns agents;
	// bot is a service account with the operator role.
	omar, opal, olivia, bot auth.Principal
}

func setup(t *testing.T) *fixture {
	t.Helper()
	database := dbtest.New(t)
	pool := database.Open(t)
	eventCatalog, err := audit.LoadCatalog(events.Files)
	if err != nil {
		t.Fatal(err)
	}
	clk := clocktest.New(epoch)
	writer := audit.NewWriter(eventCatalog, clk)
	authorizer := authz.NewAuthorizer()
	bus, logger := notify.NewMemory(), slog.New(slog.DiscardHandler)
	opts := modules.Options{
		DB: pool, Clock: clk, Writer: writer, Authorizer: authorizer, Catalog: eventCatalog,
		Credentials: agentid.NewRetirement(writer, bus, logger),
	}
	mods, err := modules.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{database: database, pool: pool, clk: clk, opts: opts, mods: mods}
	f.creds = agentid.New(agentid.Options{
		DB: pool, Clock: clk, Writer: writer, Authorizer: authorizer,
		Agents: inventory.New(inventory.Options{DB: pool, Clock: clk, HaltCoverage: inventory.NoHaltCoverage{}}),
		Bus:    bus, Logger: logger,
	})
	f.omar, f.opal = f.person(t, "Omar Operator", "operator"), f.person(t, "Opal Operator", "operator")
	f.olivia = f.person(t, "Olivia Owner", "owner")
	id := uuid.Must(uuid.NewV7())
	f.exec(t, `INSERT INTO whitetower.principals (id, kind, display_name, responsible_principal_id)
		VALUES ($1, 'service_account', 'Module bot', $2)`, id, uuid.MustParse(f.omar.ID))
	f.bot = auth.Principal{ID: id.String(), Kind: auth.ServiceAccount, Name: "Module bot", Roles: []string{"operator"}}
	return f
}

// person adds a person with the roles given.
func (f *fixture) person(t *testing.T, name string, roles ...string) auth.Principal {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	f.exec(t, `INSERT INTO whitetower.principals (id, kind, issuer, subject, display_name)
		VALUES ($1, 'human', 'https://idp.example.com', $2, $3)`, id, id.String(), name)
	return auth.Principal{ID: id.String(), Kind: auth.Human, Name: name, Roles: roles}
}

// exec runs a statement on the database, as a test would.
func (f *fixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// count runs a query that counts.
func (f *fixture) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// example returns a manifest of the contracts' examples, with its version
// set to the one given.
func example(t *testing.T, name, version string) string {
	t.Helper()
	raw, err := os.ReadFile("../../api/manifest/examples/" + name + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Replace(string(raw), "version: 0.1.0", "version: "+version, 1)
}

// quarantine is the network quarantine module's manifest at the version
// given.
func quarantine(t *testing.T, version string) string {
	t.Helper()
	return example(t, "k8s-quarantine", version)
}

// register registers the network quarantine module, as Omar.
func (f *fixture) register(t *testing.T, text string) (*modules.Module, *modules.Manifest) {
	t.Helper()
	mod, man, err := f.mods.Register(context.Background(), f.omar, strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return mod, man
}

// upload uploads a manifest of the module, as Omar.
func (f *fixture) upload(t *testing.T, module uuid.UUID, text string) *modules.Manifest {
	t.Helper()
	man, err := f.mods.Upload(context.Background(), f.omar, module, strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return man
}

// approve approves a manifest of the module, as Omar.
func (f *fixture) approve(t *testing.T, module, manifestID uuid.UUID) *modules.Manifest {
	t.Helper()
	man, err := f.mods.Approve(context.Background(), f.omar, module, manifestID)
	if err != nil {
		t.Fatal(err)
	}
	return man
}

// event is an event of the registry, as the audit log stores it.
type event struct {
	Subject *string `json:"subject"`
	Data    struct {
		Change       string            `json:"change"`
		Module       map[string]string `json:"module"`
		ModuleStatus string            `json:"module_status"`
		Manifest     map[string]string `json:"manifest"`
		Retired      []string          `json:"manifests_retired"`
		Declined     []string          `json:"manifests_declined"`
		// Reason is a credential's revocation's.
		Reason string            `json:"reason"`
		Actor  map[string]string `json:"actor"`
	} `json:"data"`
}

// events returns the events of the type given, in the order of the log.
func (f *fixture) events(t *testing.T, typ string) []event {
	t.Helper()
	rows, err := f.pool.Query(context.Background(), `SELECT canonical FROM whitetower.audit_events WHERE type = $1 ORDER BY id`, typ)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var found []event
	for rows.Next() {
		var raw []byte
		var e event
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatal(err)
		}
		found = append(found, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return found
}

// refusedWith fails the test unless err is a refusal of the kind given, and
// returns its detail.
func refusedWith(t *testing.T, name string, err error, kind modules.RefusalKind) string {
	t.Helper()
	var r *modules.Refusal
	if !errors.As(err, &r) || r.Kind != kind {
		t.Errorf("%s: got %v, want a refusal of kind %d", name, err, kind)
		return ""
	}
	return r.Detail
}

// MAN-1 and MAN-3: a registration records a pending module, named by its
// manifest, with the manifest's canonical JSON, whose SHA-256 names it.
func TestARegistrationRecordsAPendingModuleAndItsManifest(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	text := quarantine(t, "0.1.0")
	mod, man := f.register(t, text)
	if mod.Slug != "k8s-quarantine" || mod.Identity != "module" || mod.Agents != "all" || mod.Status != "pending" ||
		!mod.RegisteredAt.Equal(epoch) || mod.RegisteredBy.ID.String() != f.omar.ID || mod.RegisteredBy.DisplayName != "Omar Operator" ||
		mod.ApprovedAt != nil || mod.ApprovedBy != nil || mod.RevokedAt != nil {
		t.Fatalf("module %+v", mod)
	}
	want, err := manifest.Canonical([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(want)
	if man.ModuleID != mod.ID || man.SHA256 != hex.EncodeToString(sum[:]) || man.Version != "0.1.0" || man.Status != "pending" ||
		man.DisplayName == nil || *man.DisplayName != "Kubernetes network quarantine" || man.Vendor != "White Tower project" ||
		!slices.Equal(man.Capabilities, []string{"runtime-control"}) || !slices.Equal(man.ContractVersions, []string{"v1alpha1"}) ||
		len(man.Emits) != 4 || man.Canonical != nil || man.DecidedAt != nil || !man.UploadedAt.Equal(epoch) {
		t.Fatalf("manifest %+v", man)
	}
	got, err := f.mods.GetManifest(ctx, f.omar, mod.ID, man.ID)
	if err != nil || string(got.Canonical) != string(want) {
		t.Fatalf("the canonical JSON: %s, %v", got.Canonical, err)
	}
	uploaded := f.events(t, "whitetower.module.manifest_changed.v1")
	if len(uploaded) != 1 || uploaded[0].Subject != nil || uploaded[0].Data.Change != "uploaded" ||
		uploaded[0].Data.Module["id"] != mod.ID.String() || uploaded[0].Data.Module["slug"] != "k8s-quarantine" ||
		uploaded[0].Data.ModuleStatus != "pending" || uploaded[0].Data.Manifest["sha256"] != man.SHA256 ||
		uploaded[0].Data.Manifest["version"] != "0.1.0" || uploaded[0].Data.Actor["id"] != f.omar.ID {
		t.Fatalf("events %+v", uploaded)
	}

	// A manifest in JSON is read as it is; its module runs as its agent.
	ep := example(t, "ep-python", "0.1.0")
	canonical, err := manifest.Canonical([]byte(ep))
	if err != nil {
		t.Fatal(err)
	}
	epModule, epManifest, err := f.mods.Register(ctx, f.omar, strings.NewReader(" \n"+string(canonical)))
	if err != nil {
		t.Fatal(err)
	}
	if epModule.Identity != "agent" || epModule.Agents != "self" ||
		!slices.Equal(epManifest.Capabilities, []string{"enforcement-point", "policy-engine"}) {
		t.Errorf("the enforcement point %+v, %+v", epModule, epManifest)
	}

	list, more, err := f.mods.List(ctx, f.omar, nil, nil, 1)
	if err != nil || !more || len(list) != 1 || list[0].ID != epModule.ID {
		t.Fatalf("the first page: %+v, %v, %v", list, more, err)
	}
	list, more, err = f.mods.List(ctx, f.bot, new("pending"), &list[0].ID, 10)
	if err != nil || more || len(list) != 1 || list[0].ID != mod.ID {
		t.Fatalf("the second page, as a service account: %+v, %v, %v", list, more, err)
	}
	if list, _, err := f.mods.List(ctx, f.omar, new("approved"), nil, 10); err != nil || len(list) != 0 {
		t.Errorf("the approved modules: %+v, %v", list, err)
	}
}

// MAN-3 and plan P1-07.1, decision 6: the approval of a module's first
// manifest approves the module; each later manifest is approved on its own,
// several may be approved at once, and only a retirement ends one. A
// manifest that was declined or retired never returns. In the MVP the
// person who uploaded a manifest may approve it.
func TestEachManifestIsDecidedOnItsOwn(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	mod, first := f.register(t, quarantine(t, "0.1.0"))
	f.clk.Advance(time.Minute)
	approved := f.approve(t, mod.ID, first.ID)
	if approved.Status != "approved" || approved.DecidedBy == nil || approved.DecidedBy.ID.String() != f.omar.ID ||
		!approved.DecidedAt.Equal(epoch.Add(time.Minute)) {
		t.Fatalf("approved %+v", approved)
	}
	got, err := f.mods.Get(ctx, f.omar, mod.ID)
	if err != nil || got.Status != "approved" || got.ApprovedBy == nil || got.ApprovedBy.ID.String() != f.omar.ID ||
		!got.ApprovedAt.Equal(epoch.Add(time.Minute)) {
		t.Fatalf("the module after its first approval: %+v, %v", got, err)
	}

	f.clk.Advance(time.Minute)
	second := f.upload(t, mod.ID, quarantine(t, "0.2.0"))
	if second.Status != "pending" || second.SHA256 == first.SHA256 {
		t.Fatalf("the second manifest %+v", second)
	}
	if _, err := f.mods.Approve(ctx, f.opal, mod.ID, second.ID); err != nil {
		t.Fatal(err)
	}
	got, err = f.mods.Get(ctx, f.omar, mod.ID)
	if err != nil || !got.ApprovedAt.Equal(epoch.Add(time.Minute)) || got.ApprovedBy.ID.String() != f.omar.ID {
		t.Fatalf("a later approval changed the module's: %+v, %v", got, err)
	}
	retired, err := f.mods.Retire(ctx, f.omar, mod.ID, first.ID)
	if err != nil || retired.Status != "retired" || retired.RetiredBy == nil || retired.DecidedBy.ID.String() != f.omar.ID {
		t.Fatalf("retired %+v, %v", retired, err)
	}
	third := f.upload(t, mod.ID, quarantine(t, "0.3.0"))
	declined, err := f.mods.Decline(ctx, f.omar, mod.ID, third.ID)
	if err != nil || declined.Status != "declined" || declined.DecidedBy == nil {
		t.Fatalf("declined %+v, %v", declined, err)
	}
	for name, text := range map[string]string{"a declined manifest": quarantine(t, "0.3.0"), "a retired manifest": quarantine(t, "0.1.0"), "an approved manifest": quarantine(t, "0.2.0")} {
		_, err := f.mods.Upload(ctx, f.omar, mod.ID, strings.NewReader(text))
		refusedWith(t, name+" uploaded again", err, modules.Conflict)
	}

	list, more, err := f.mods.ListManifests(ctx, f.bot, mod.ID, nil, 2)
	if err != nil || !more || len(list) != 2 || list[0].ID != third.ID || list[1].ID != second.ID || list[0].Canonical != nil {
		t.Fatalf("the first page: %+v, %v, %v", list, more, err)
	}
	list, more, err = f.mods.ListManifests(ctx, f.omar, mod.ID, &list[1].ID, 2)
	if err != nil || more || len(list) != 1 || list[0].ID != first.ID {
		t.Fatalf("the second page: %+v, %v, %v", list, more, err)
	}

	var changes []string
	for _, e := range f.events(t, "whitetower.module.manifest_changed.v1") {
		changes = append(changes, e.Data.Change+":"+e.Data.Manifest["version"]+":"+e.Data.ModuleStatus)
	}
	want := []string{
		"uploaded:0.1.0:pending", "approved:0.1.0:approved", "uploaded:0.2.0:approved", "approved:0.2.0:approved",
		"retired:0.1.0:approved", "uploaded:0.3.0:approved", "declined:0.3.0:approved",
	}
	if !slices.Equal(changes, want) {
		t.Errorf("events %v, want %v", changes, want)
	}
	for name, tt := range map[string]struct {
		call func() error
		kind modules.RefusalKind
	}{
		"an approved manifest approved again": {func() error { _, err := f.mods.Approve(ctx, f.omar, mod.ID, second.ID); return err }, modules.Conflict},
		"an approved manifest declined":       {func() error { _, err := f.mods.Decline(ctx, f.omar, mod.ID, second.ID); return err }, modules.Conflict},
		"a declined manifest retired":         {func() error { _, err := f.mods.Retire(ctx, f.omar, mod.ID, third.ID); return err }, modules.Conflict},
		"a retired manifest retired again":    {func() error { _, err := f.mods.Retire(ctx, f.omar, mod.ID, first.ID); return err }, modules.Conflict},
		"a manifest that does not exist":      {func() error { _, err := f.mods.Approve(ctx, f.omar, mod.ID, uuid.Must(uuid.NewV7())); return err }, modules.NotFound},
		"a manifest of a module that does not exist": {func() error {
			_, err := f.mods.Approve(ctx, f.omar, uuid.Must(uuid.NewV7()), second.ID)
			return err
		}, modules.NotFound},
		"another module's manifest read": {func() error {
			other, _ := f.register(t, example(t, "mock-module", "0.1.0"))
			_, err := f.mods.GetManifest(ctx, f.omar, other.ID, second.ID)
			return err
		}, modules.NotFound},
	} {
		refusedWith(t, name, tt.call(), tt.kind)
	}
}

// MAN-1, MAN-3 and MAN-6, and T-10: a manifest that the registry refuses is
// refused in words that name what is wrong and where, and never repeat what
// it holds.
func TestAManifestIsRefusedWithoutRepeatingIt(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	text := quarantine(t, "0.1.0")
	mod, _ := f.register(t, text)
	for _, tt := range []struct {
		name, text, want, secret string
		kind                     modules.RefusalKind
	}{
		{"YAML that does not parse", "metadata: [s3cr3t", "not YAML", "s3cr3t", modules.Invalid},
		{"an alias", strings.Replace(text, "vendor: White Tower project", "vendor: &s3cr3t White Tower project", 1), "anchor", "s3cr3t", modules.Invalid},
		{"a member that the schema does not define", strings.Replace(text, "  license: Apache-2.0", "  license: Apache-2.0\n  s3cr3tmember: x", 1), "/metadata: a member that the schema does not define", "s3cr3tmember", modules.Invalid},
		{"a missing member", strings.Replace(text, "  license: Apache-2.0\n", "", 1), "/metadata: lacks license", "", modules.Invalid},
		{"a value that the schema does not allow", strings.Replace(text, "agents: all", "agents: s3cr3t", 1), "/spec/agents: a value that the schema does not allow", "s3cr3t", modules.Invalid},
		{"a capability of no form", strings.Replace(text, "- name: runtime-control", "- name: s3cr3t-capability", 1), "/spec/capabilities/0: a value that matches none of the forms", "s3cr3t", modules.Invalid},
		{"a type that the catalog does not have", strings.Replace(text, "- whitetower.instance.started.v1", "- whitetower.secret_thing.happened.v1", 1), "/spec/events/emits/0: a type that the event catalog does not have", "secret_thing", modules.Invalid},
		{"a type that only the core emits", strings.Replace(text, "- whitetower.instance.started.v1", "- whitetower.module.revoked.v1", 1), "/spec/events/emits/0: a type that only the core emits", "module.revoked", modules.Invalid},
		{"a type that its capabilities do not emit", strings.Replace(text, "- whitetower.instance.started.v1", "- whitetower.decision.made.v1", 1), "/spec/events/emits/0: a type that none of the manifest's capabilities emits", "decision.made", modules.Invalid},
		{"more than 64 KiB", text + "# " + strings.Repeat("s3cr3t ", 10000) + "\n", "larger than 64 KiB", "s3cr3t", modules.TooLarge},
		{"no document", "", "no document", "", modules.Invalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := f.mods.Register(ctx, f.omar, strings.NewReader(tt.text))
			detail := refusedWith(t, "registering", err, tt.kind)
			if !strings.Contains(detail, tt.want) {
				t.Errorf("the refusal %q does not say %q", detail, tt.want)
			}
			if tt.secret != "" && strings.Contains(detail, tt.secret) {
				t.Errorf("the refusal %q repeats %q", detail, tt.secret)
			}
		})
	}
	for _, tt := range []struct{ name, text, want string }{
		{"another name", strings.Replace(quarantine(t, "0.2.0"), "name: k8s-quarantine", "name: k8s-isolation", 1), "/metadata/name is not the module's name"},
		{"other agents", strings.Replace(quarantine(t, "0.2.0"), "agents: all", "agents: bound", 1), "/spec/agents is not the module's"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := f.mods.Upload(ctx, f.omar, mod.ID, strings.NewReader(tt.text))
			if detail := refusedWith(t, "uploading", err, modules.Invalid); !strings.Contains(detail, tt.want) || strings.Contains(detail, "isolation") {
				t.Errorf("the refusal %q, want %q", detail, tt.want)
			}
		})
	}
	_, _, err := f.mods.Register(ctx, f.omar, strings.NewReader(quarantine(t, "0.9.0")))
	refusedWith(t, "a name registered already", err, modules.Conflict)
	if n := f.count(t, `SELECT count(*) FROM whitetower.module_manifests`); n != 1 {
		t.Errorf("%d manifests recorded, want the first only", n)
	}
}

// Plan P1-07.1, decision 7: only a person who holds module.manage, within
// a token's scopes and never in a break-glass session, changes a module; a
// service account reads only.
func TestOnlyAPersonWhoManagesModulesChangesOne(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	mod, man := f.register(t, quarantine(t, "0.1.0"))
	scoped := f.omar
	scoped.Scopes = []string{"inventory.view"}
	breakglass := f.omar
	breakglass.IsBreakglass = true
	for name, caller := range map[string]auth.Principal{
		"a service account": f.bot, "an agent's owner": f.olivia, "a token without module.manage": scoped, "a break-glass session": breakglass,
	} {
		_, _, err := f.mods.Register(ctx, caller, strings.NewReader(quarantine(t, "0.2.0")))
		refusedWith(t, name+" registers", err, modules.Forbidden)
		_, err = f.mods.Upload(ctx, caller, mod.ID, strings.NewReader(quarantine(t, "0.2.0")))
		refusedWith(t, name+" uploads", err, modules.Forbidden)
		_, err = f.mods.Approve(ctx, caller, mod.ID, man.ID)
		refusedWith(t, name+" approves", err, modules.Forbidden)
		_, err = f.mods.Decline(ctx, caller, mod.ID, man.ID)
		refusedWith(t, name+" declines", err, modules.Forbidden)
		_, err = f.mods.Retire(ctx, caller, mod.ID, man.ID)
		refusedWith(t, name+" retires", err, modules.Forbidden)
		_, err = f.mods.Revoke(ctx, caller, mod.ID)
		refusedWith(t, name+" revokes", err, modules.Forbidden)
	}
	for name, caller := range map[string]auth.Principal{"an agent's owner": f.olivia, "a token without module.manage": scoped, "a break-glass session": breakglass} {
		_, err := f.mods.Get(ctx, caller, mod.ID)
		refusedWith(t, name+" reads", err, modules.Forbidden)
	}
	if _, err := f.mods.Get(ctx, f.bot, mod.ID); err != nil {
		t.Errorf("a service account with the operator role reads: %v", err)
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.audit_events WHERE type LIKE 'whitetower.module.%'`); n != 1 {
		t.Errorf("%d events of modules, want the registration's", n)
	}
}

// Plan P1-07.1, decision 2: a module has at most 5 manifests pending and 20
// pending or approved, and the deployment at most 100 pending modules.
func TestTheRegistryIsBounded(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	mod, first := f.register(t, quarantine(t, "0.1.0"))
	f.approve(t, mod.ID, first.ID)
	for i := 2; i <= 20; i++ {
		man := f.upload(t, mod.ID, quarantine(t, fmt.Sprintf("0.%d.0", i)))
		if i <= 15 {
			f.approve(t, mod.ID, man.ID)
		}
	}
	_, err := f.mods.Upload(ctx, f.omar, mod.ID, strings.NewReader(quarantine(t, "0.21.0")))
	if detail := refusedWith(t, "a sixth pending manifest", err, modules.Conflict); !strings.Contains(detail, "5 manifests pending") {
		t.Errorf("the refusal %q", detail)
	}
	var pending uuid.UUID
	if err := f.pool.QueryRow(ctx, `SELECT id FROM whitetower.module_manifests WHERE status = 'pending' LIMIT 1`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	f.approve(t, mod.ID, pending)
	_, err = f.mods.Upload(ctx, f.omar, mod.ID, strings.NewReader(quarantine(t, "0.21.0")))
	if detail := refusedWith(t, "a twenty-first manifest in force", err, modules.Conflict); !strings.Contains(detail, "20 manifests pending or approved") {
		t.Errorf("the refusal %q", detail)
	}
	if _, err := f.mods.Retire(ctx, f.omar, mod.ID, first.ID); err != nil {
		t.Fatal(err)
	}
	f.upload(t, mod.ID, quarantine(t, "0.21.0"))

	// 99 pending modules besides the one below, as registrations would
	// leave them.
	f.exec(t, `INSERT INTO whitetower.modules (id, slug, identity, agents, registered_by, registered_at, updated_at)
		SELECT gen_random_uuid(), 'pending-' || n, 'module', 'bound', $1, $2, $2 FROM generate_series(1, 99) AS n`,
		uuid.MustParse(f.omar.ID), epoch)
	f.register(t, example(t, "mock-module", "0.1.0"))
	_, _, err = f.mods.Register(ctx, f.omar, strings.NewReader(strings.Replace(quarantine(t, "0.1.0"), "name: k8s-quarantine", "name: k8s-other", 1)))
	if detail := refusedWith(t, "a hundred and first pending module", err, modules.Conflict); !strings.Contains(detail, "100 modules wait") {
		t.Errorf("the refusal %q", detail)
	}
}

// key is a new ES256 public key, as a credential takes it.
func key(t *testing.T) agentid.KeyInput {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return agentid.KeyInput{JWK: map[string]any{"kty": "EC", "crv": "P-256", "x": enc(point[1:33]), "y": enc(point[33:])}}
}

// approvedModule registers the network quarantine module, approves it, and
// gives it a credential.
func (f *fixture) approvedModule(t *testing.T) (*modules.Module, *modules.Manifest) {
	t.Helper()
	mod, man := f.register(t, quarantine(t, "0.1.0"))
	f.approve(t, mod.ID, man.ID)
	if _, err := f.creds.RegisterForModule(context.Background(), f.omar, mod.ID, key(t), "production", nil); err != nil {
		t.Fatal(err)
	}
	return mod, man
}

// MAN-4: a module's revocation is final, and in its transaction retires
// its approved manifests, declines its pending ones and revokes its
// credentials, each revocation with its event.
func TestRevokingAModuleEndsItsManifestsAndCredentials(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	mod, first := f.approvedModule(t)
	second := f.approve(t, mod.ID, f.upload(t, mod.ID, quarantine(t, "0.2.0")).ID)
	third := f.upload(t, mod.ID, quarantine(t, "0.3.0"))
	if _, err := f.creds.RegisterForModule(ctx, f.omar, mod.ID, key(t), "non_production", nil); err != nil {
		t.Fatal(err)
	}
	other, _ := f.approvedModule2(t)
	f.clk.Advance(time.Hour)
	got, err := f.mods.Revoke(ctx, f.opal, mod.ID)
	if err != nil || got.Status != "revoked" || got.RevokedBy == nil || got.RevokedBy.ID.String() != f.opal.ID ||
		!got.RevokedAt.Equal(epoch.Add(time.Hour)) || got.ApprovedAt == nil {
		t.Fatalf("revoked %+v, %v", got, err)
	}
	statuses := map[string]string{}
	list, _, err := f.mods.ListManifests(ctx, f.omar, mod.ID, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range list {
		statuses[m.Version] = m.Status
	}
	if statuses["0.1.0"] != "retired" || statuses["0.2.0"] != "retired" || statuses["0.3.0"] != "declined" {
		t.Errorf("manifests %v", statuses)
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.machine_credentials WHERE module_id = $1 AND revocation_reason = 'module_revoked'`, mod.ID); n != 2 {
		t.Errorf("%d credentials revoked by the revocation, want 2", n)
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.machine_credentials WHERE module_id = $1 AND status = 'active'`, other); n != 1 {
		t.Error("the revocation revoked another module's credential")
	}
	revoked := f.events(t, "whitetower.module.revoked.v1")
	wantRetired := []string{first.SHA256, second.SHA256}
	slices.Sort(wantRetired)
	if len(revoked) != 1 || revoked[0].Subject != nil || revoked[0].Data.Module["slug"] != "k8s-quarantine" ||
		!slices.Equal(revoked[0].Data.Retired, wantRetired) || !slices.Equal(revoked[0].Data.Declined, []string{third.SHA256}) ||
		revoked[0].Data.Actor["id"] != f.opal.ID {
		t.Errorf("events %+v", revoked)
	}
	n := 0
	for _, e := range f.events(t, "whitetower.credential.revoked.v1") {
		if e.Data.Reason == "module_revoked" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d credential revocations recorded, want 2", n)
	}

	for name, tt := range map[string]struct {
		call func() error
		kind modules.RefusalKind
	}{
		"a revoked module revoked again": {func() error { _, err := f.mods.Revoke(ctx, f.omar, mod.ID); return err }, modules.Conflict},
		"a revoked module given a manifest": {func() error {
			_, err := f.mods.Upload(ctx, f.omar, mod.ID, strings.NewReader(quarantine(t, "0.4.0")))
			return err
		}, modules.Conflict},
		"a revoked module's manifest retired again": {func() error { _, err := f.mods.Retire(ctx, f.omar, mod.ID, second.ID); return err }, modules.Conflict},
		"a module that does not exist revoked": {func() error {
			_, err := f.mods.Revoke(ctx, f.omar, uuid.Must(uuid.NewV7()))
			return err
		}, modules.NotFound},
	} {
		refusedWith(t, name, tt.call(), tt.kind)
	}
	if _, err := f.creds.RegisterForModule(ctx, f.omar, mod.ID, key(t), "production", nil); err == nil {
		t.Error("a revoked module took a credential")
	}
}

// approvedModule2 is approvedModule for a second module, the mock module,
// and returns its ID.
func (f *fixture) approvedModule2(t *testing.T) (uuid.UUID, *modules.Manifest) {
	t.Helper()
	mod, man := f.register(t, example(t, "mock-module", "0.1.0"))
	f.approve(t, mod.ID, man.ID)
	if _, err := f.creds.RegisterForModule(context.Background(), f.omar, mod.ID, key(t), "production", nil); err != nil {
		t.Fatal(err)
	}
	return mod.ID, man
}

// credentialLock is the statement that takes the advisory lock of a
// holder's credentials, as the credentials take it: class "WTcr", and the
// FNV-1a hash of the holder's ID.
func credentialLock(id uuid.UUID) string {
	h := fnv.New32a()
	_, _ = h.Write(id[:])
	return fmt.Sprintf("SELECT pg_advisory_xact_lock(%d, %d)", 0x57546372, int32(h.Sum32())) //nolint:gosec // G115: as the credentials wrap it
}

// holding begins a transaction on a connection of its own, runs the
// statements given in it, and keeps their locks until the test ends or the
// function it returns ends the transaction.
func (f *fixture) holding(t *testing.T, statements ...string) (release func()) {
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
	return func() { _ = tx.Rollback(context.Background()) }
}

// awaitLockWaits waits until n sessions of the test's database wait for a
// lock.
func (f *fixture) awaitLockWaits(t *testing.T, n int) {
	t.Helper()
	waiting := func() int {
		return f.count(t, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`)
	}
	for deadline := time.Now().Add(10 * time.Second); waiting() < n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d sessions never waited for a lock", n)
		}
	}
}

// Plan P1-07.1, decision 8: a credential's registration that races the
// module's revocation is refused, or revoked by it, and never left active.
// The revocation holds the module's row while it waits for the credential
// lock, and the registration's insert, which takes KEY SHARE of that row,
// goes through, so that neither waits for the other for ever.
func TestACredentialThatRacesTheRevocationIsNeverLeftActive(t *testing.T) {
	for name, registrationFirst := range map[string]bool{"the registration first": true, "the revocation first": false} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			ctx := context.Background()
			mod, man := f.register(t, quarantine(t, "0.1.0"))
			f.approve(t, mod.ID, man.ID)
			release := f.holding(t, credentialLock(mod.ID))
			registered, revoked := make(chan error, 1), make(chan error, 1)
			register := func() {
				_, err := f.creds.RegisterForModule(ctx, f.omar, mod.ID, key(t), "production", nil)
				registered <- err
			}
			revoke := func() {
				_, err := f.mods.Revoke(ctx, f.omar, mod.ID)
				revoked <- err
			}
			if registrationFirst {
				go register()
				f.awaitLockWaits(t, 1)
				go revoke()
			} else {
				go revoke()
				f.awaitLockWaits(t, 1)
				go register()
			}
			f.awaitLockWaits(t, 2)
			release()
			if err := <-revoked; err != nil {
				t.Fatalf("the revocation: %v", err)
			}
			regErr := <-registered
			if registrationFirst {
				if regErr != nil {
					t.Fatalf("the registration: %v", regErr)
				}
				if n := f.count(t, `SELECT count(*) FROM whitetower.machine_credentials WHERE module_id = $1 AND revocation_reason = 'module_revoked'`, mod.ID); n != 1 {
					t.Errorf("%d credentials revoked by the revocation, want the one registered", n)
				}
			} else if regErr == nil {
				t.Error("a revoked module took a credential")
			}
			if n := f.count(t, `SELECT count(*) FROM whitetower.machine_credentials WHERE module_id = $1 AND status = 'active'`, mod.ID); n != 0 {
				t.Errorf("%d credentials of the revoked module are active", n)
			}
		})
	}
}

// impatient returns the registry on connections that wait at most 200 ms
// for a lock.
func (f *fixture) impatient(t *testing.T) *modules.Modules {
	t.Helper()
	cfg := f.database.Config
	cfg.URL += "&lock_timeout=200ms"
	pool, err := db.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	opts := f.opts
	opts.DB = pool
	mods, err := modules.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return mods
}

// Plan P1-07.1, decision 8, and the order of the registry's writers: every
// check that can refuse the caller comes before any lock, so that refused
// requests hold nothing, while the allowed caller waits for the lock.
func TestARefusedCallerTakesNoLock(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	mod, man := f.register(t, quarantine(t, "0.1.0"))
	impatient := f.impatient(t)
	f.holding(t, "SELECT 1 FROM whitetower.modules FOR UPDATE", fmt.Sprintf("SELECT pg_advisory_xact_lock(%d, 0)", 0x57546d64))
	for name, tt := range map[string]struct {
		call func() error
		kind modules.RefusalKind
	}{
		"a service account registers": {func() error {
			_, _, err := impatient.Register(ctx, f.bot, strings.NewReader(example(t, "mock-module", "0.1.0")))
			return err
		}, modules.Forbidden},
		"an invalid manifest is registered": {func() error {
			_, _, err := impatient.Register(ctx, f.omar, strings.NewReader("metadata: {}"))
			return err
		}, modules.Invalid},
		"a name registered already": {func() error {
			_, _, err := impatient.Register(ctx, f.omar, strings.NewReader(quarantine(t, "0.2.0")))
			return err
		}, modules.Conflict},
		"a manifest given twice": {func() error {
			_, err := impatient.Upload(ctx, f.omar, mod.ID, strings.NewReader(quarantine(t, "0.1.0")))
			return err
		}, modules.Conflict},
		"a pending manifest retired": {func() error { _, err := impatient.Retire(ctx, f.omar, mod.ID, man.ID); return err }, modules.Conflict},
		"an owner revokes":           {func() error { _, err := impatient.Revoke(ctx, f.olivia, mod.ID); return err }, modules.Forbidden},
	} {
		refusedWith(t, name, tt.call(), tt.kind)
	}
	for name, call := range map[string]func() error{
		"a registration": func() error {
			_, _, err := impatient.Register(ctx, f.omar, strings.NewReader(example(t, "mock-module", "0.1.0")))
			return err
		},
		"an approval": func() error { _, err := impatient.Approve(ctx, f.omar, mod.ID, man.ID); return err },
	} {
		if err := call(); err == nil || !strings.Contains(err.Error(), "55P03") {
			t.Errorf("%s: got %v, want it to wait for the lock", name, err)
		}
	}
}

// The design of the halt path, section 2, and plan P1-07.1, decision 8: a
// revocation that waits for the module's credential lock holds the module's
// row FOR NO KEY UPDATE, which lets through the KEY SHARE that a
// credential's insert takes of it, so that the registration that holds the
// credential lock finishes rather than deadlocking with the revocation.
func TestARevocationThatWaitsLetsACredentialsInsertThrough(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	mod, man := f.register(t, quarantine(t, "0.1.0"))
	f.approve(t, mod.ID, man.ID)
	release := f.holding(t, credentialLock(mod.ID))
	revoked := make(chan error, 1)
	go func() {
		_, err := f.mods.Revoke(ctx, f.omar, mod.ID)
		revoked <- err
	}()
	f.awaitLockWaits(t, 1)
	cfg := f.database.Config
	cfg.URL += "&lock_timeout=200ms"
	impatient, err := db.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer impatient.Close()
	if _, err := impatient.Exec(ctx, `SELECT 1 FROM whitetower.modules WHERE id = $1 FOR KEY SHARE`, mod.ID); err != nil {
		t.Errorf("a credential's insert while the revocation waits: %v", err)
	}
	release()
	if err := <-revoked; err != nil {
		t.Fatal(err)
	}
}
