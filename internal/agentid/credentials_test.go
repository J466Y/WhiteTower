package agentid_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/J466Y/WhiteTower/api/events"
	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/clock/clocktest"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/db/dbtest"
	"github.com/J466Y/WhiteTower/internal/platform/keys"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
)

var epoch = time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)

// fixture is the credentials on a database of their own, with an agent in
// service that Olivia owns and Dave is a delegate of, and people in every
// role.
type fixture struct {
	database *dbtest.Database
	pool     *db.DB
	clk      *clocktest.Fake
	opts     agentid.Options
	creds    *agentid.Credentials
	agent    uuid.UUID
	// olivia owns the agent and dave is its delegate; otto owns another;
	// omar is an operator, alex on the advisory committee, ada an auditor,
	// uma a user and bot a service account with the operator role.
	olivia, dave, otto, omar, alex, ada, uma, bot auth.Principal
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
	opts := agentid.Options{
		DB: pool, Clock: clk, Writer: audit.NewWriter(eventCatalog, clk), Authorizer: authz.NewAuthorizer(),
		Agents: inventory.New(inventory.Options{DB: pool, Clock: clk, HaltCoverage: inventory.NoHaltCoverage{}}),
		Bus:    notify.NewMemory(), Logger: slog.New(slog.DiscardHandler),
	}
	f := &fixture{database: database, pool: pool, clk: clk, opts: opts, creds: agentid.New(opts)}
	f.olivia, f.dave, f.otto = f.person(t, "Olivia Owner", "owner"), f.person(t, "Dave Delegate", "owner"), f.person(t, "Otto Owner", "owner")
	f.omar, f.alex, f.ada = f.person(t, "Omar Operator", "operator"), f.person(t, "Alex Advisory", "advisory"), f.person(t, "Ada Auditor", "auditor")
	f.uma = f.person(t, "Uma User", "user")
	f.bot = f.serviceAccount(t, "operator")
	f.agent = f.addAgent(t, "invoice-triage", "active")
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

// serviceAccount adds a service account with the roles given, for which Omar
// is responsible.
func (f *fixture) serviceAccount(t *testing.T, roles ...string) auth.Principal {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	f.exec(t, `INSERT INTO whitetower.principals (id, kind, display_name, responsible_principal_id)
		VALUES ($1, 'service_account', 'Key bot', $2)`, id, uuid.MustParse(f.omar.ID))
	return auth.Principal{ID: id.String(), Kind: auth.ServiceAccount, Name: "Key bot", Roles: roles}
}

// addAgent adds an agent in the lifecycle state given, with its governance
// state and the attributes that tokens carry, which Olivia owns, Dave is a
// delegate of, and Otto created, as plan P1-04 would.
func (f *fixture) addAgent(t *testing.T, slug, state string) uuid.UUID {
	t.Helper()
	useCase, agent := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	otto := uuid.MustParse(f.otto.ID)
	f.exec(t, `INSERT INTO whitetower.use_cases (id, title, description, business_justification, created_by)
		VALUES ($1, 'Use', 'Use.', 'Use.', $2)`, useCase, otto)
	var suspendedFrom, reason *string
	var suspendedAt, retiredAt *time.Time
	switch state {
	case "suspended":
		suspendedFrom, reason, suspendedAt = new("active"), new("manual"), &epoch
	case "retired":
		retiredAt = &epoch
	}
	f.exec(t, `INSERT INTO whitetower.agents (id, slug, name, description, kind, risk_tier, use_case_id, created_by,
		  lifecycle_state, suspended_from, suspension_reason, suspended_at, retired_at, harness)
		VALUES ($1, $2, $2, 'An agent.', 'in_house', 'low', $3, $4, $5, $6, $7, $8, $9, '{"framework": "langgraph"}')`,
		agent, slug, useCase, otto, state, suspendedFrom, reason, suspendedAt, retiredAt)
	f.exec(t, `INSERT INTO whitetower.governance_state (agent_id, lifecycle_state, lease_ttl_seconds, attributes, state_version)
		VALUES ($1, $2, 30, jsonb_build_object('slug', $3::text, 'kind', 'in_house', 'risk_tier', 'low',
		  'data_categories', '[]'::jsonb, 'labels', '{}'::jsonb, 'owner_id', $4::uuid), whitetower.next_governance_version())`,
		agent, state, slug, uuid.MustParse(f.olivia.ID))
	for _, o := range []struct {
		who  auth.Principal
		role string
	}{{f.olivia, "primary"}, {f.dave, "delegate"}} {
		f.exec(t, `INSERT INTO whitetower.agent_owners (id, agent_id, principal_id, role, assigned_by)
			VALUES ($1, $2, $3, $4, $3)`, uuid.New(), agent, uuid.MustParse(o.who.ID), o.role)
	}
	return agent
}

// addModule adds a module whose instances authenticate as the module, in
// the status given.
func (f *fixture) addModule(t *testing.T, slug, status string) uuid.UUID {
	t.Helper()
	return f.addModuleAs(t, slug, status, "module")
}

// addModuleAs adds a module whose instances authenticate as identity says,
// in the status given: pending, as a registration writes it, then approved
// and revoked, as the registry would.
func (f *fixture) addModuleAs(t *testing.T, slug, status, identity string) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	omar := uuid.MustParse(f.omar.ID)
	agents := map[string]string{"agent": "self", "module": "all"}[identity]
	f.exec(t, `INSERT INTO whitetower.modules (id, slug, identity, agents, registered_by, registered_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $6)`, id, slug, identity, agents, omar, epoch)
	if status != "pending" {
		f.exec(t, `UPDATE whitetower.modules SET status = 'approved', approved_by = $2, approved_at = $3 WHERE id = $1`, id, omar, epoch)
	}
	if status == "revoked" {
		f.exec(t, `UPDATE whitetower.modules SET status = 'revoked', revoked_by = $2, revoked_at = $3 WHERE id = $1`, id, omar, epoch)
	}
	return id
}

// exec runs a statement on the database, as plan P1-04 or a test would.
func (f *fixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// key is a key pair whose public half a test registers.
type key struct {
	jwk map[string]any
	pem string
}

// newKey makes an ES256 key, given as a JWK.
func newKey(t *testing.T) key {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := private.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return key{jwk: map[string]any{"kty": "EC", "crv": "P-256", "x": enc(point[1:33]), "y": enc(point[33:])}}
}

// newEdKey makes an EdDSA key, given as a PEM text.
func newEdKey(t *testing.T) key {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return key{pem: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
}

func (k key) input() agentid.KeyInput {
	if k.pem != "" {
		return agentid.KeyInput{PEM: &k.pem}
	}
	return agentid.KeyInput{JWK: k.jwk}
}

// register registers a new key for the agent as Olivia, which must succeed.
func (f *fixture) register(t *testing.T, agent uuid.UUID, environment string) *agentid.Credential {
	t.Helper()
	c, err := f.creds.Register(context.Background(), f.olivia, agent, newKey(t).input(), environment, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// event is an event of the credentials, as the audit log stores it.
type event struct {
	Subject string `json:"subject"`
	Data    struct {
		Holder      map[string]string `json:"holder"`
		Thumbprint  string            `json:"thumbprint"`
		Algorithm   string            `json:"algorithm"`
		Environment string            `json:"environment"`
		ExpiresAt   string            `json:"expires_at"`
		Replaces    string            `json:"replaces"`
		Reason      string            `json:"reason"`
		ReplacedBy  string            `json:"replaced_by"`
		Actor       map[string]string `json:"actor"`
	} `json:"data"`
	RequestID string `json:"wtrequestid"`
}

// events returns the events of a type, oldest first.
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

// count counts the rows that a query finds.
func (f *fixture) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// refusedWith fails the test unless err is a refusal of the kind given, and
// returns its detail.
func refusedWith(t *testing.T, name string, err error, kind agentid.RefusalKind) string {
	t.Helper()
	var r *agentid.Refusal
	if !errors.As(err, &r) || r.Kind != kind {
		t.Errorf("%s: got %v, want a refusal of kind %d", name, err, kind)
		return ""
	}
	return r.Detail
}

func TestOwnersAndOperatorsRegisterCredentials(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	es := newKey(t)
	expires := epoch.Add(90*24*time.Hour + 1500*time.Microsecond)
	f.clk.Advance(time.Minute)
	got, err := f.creds.Register(ctx, f.olivia, f.agent, es.input(), "non_production", &expires)
	if err != nil {
		t.Fatal(err)
	}
	keep := expires.Truncate(time.Millisecond)
	if len(got.Thumbprint) != 43 || got.Algorithm != "ES256" || got.Environment != "non_production" || got.Status != "active" ||
		got.PublicJWK["x"] != es.jwk["x"] || got.PublicJWK["y"] != es.jwk["y"] || len(got.PublicJWK) != 4 ||
		!got.CreatedAt.Equal(epoch.Add(time.Minute)) || got.ExpiresAt == nil || !got.ExpiresAt.Equal(keep) ||
		got.CreatedBy != (agentid.Actor{Type: "human", ID: uuid.MustParse(f.olivia.ID), DisplayName: "Olivia Owner"}) ||
		got.RevokedAt != nil || got.RevokedBy != nil || got.RevocationReason != "" || got.LastUsedAt != nil {
		t.Fatalf("credential %+v", got)
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.machine_credentials WHERE key_id = $1 AND thumbprint = $1 AND agent_id = $2`,
		got.Thumbprint, f.agent); n != 1 {
		t.Fatalf("%d rows name the credential by its thumbprint", n)
	}
	registered := f.events(t, "whitetower.credential.registered.v1")
	if len(registered) != 1 || registered[0].Subject != f.agent.String() ||
		registered[0].Data.Holder["type"] != "agent" || registered[0].Data.Holder["id"] != f.agent.String() ||
		registered[0].Data.Thumbprint != got.Thumbprint || registered[0].Data.Algorithm != "ES256" ||
		registered[0].Data.Environment != "non_production" || registered[0].Data.ExpiresAt != keep.Format("2006-01-02T15:04:05.000Z") ||
		registered[0].Data.Actor["type"] != "human" || registered[0].Data.Actor["id"] != f.olivia.ID || registered[0].Data.Replaces != "" {
		t.Fatalf("registered events %+v", registered)
	}

	// A delegate registers an EdDSA key given in PEM, and an operator another.
	ed, err := f.creds.Register(ctx, f.dave, f.agent, newEdKey(t).input(), "production", nil)
	if err != nil || ed.Algorithm != "EdDSA" || ed.Environment != "production" || ed.ExpiresAt != nil || ed.PublicJWK["kty"] != "OKP" {
		t.Fatalf("a delegate's credential %+v, %v", ed, err)
	}
	byOmar, err := f.creds.Register(ctx, f.omar, f.agent, newKey(t).input(), "production", nil)
	if err != nil || byOmar.CreatedBy.DisplayName != "Omar Operator" {
		t.Fatalf("an operator's credential %+v, %v", byOmar, err)
	}

	// The list, newest first, a page at a time.
	page, more, err := f.creds.List(ctx, f.olivia, f.agent, nil, 2)
	if err != nil || !more || len(page) != 2 || page[0].Thumbprint != byOmar.Thumbprint || page[1].Thumbprint != ed.Thumbprint {
		t.Fatalf("first page %+v, %v, %v", page, more, err)
	}
	last, more, err := f.creds.List(ctx, f.omar, f.agent, &page[1].ID, 2)
	if err != nil || more || len(last) != 1 || last[0].Thumbprint != got.Thumbprint {
		t.Fatalf("last page %+v, %v, %v", last, more, err)
	}
	if _, _, err := f.creds.List(ctx, f.olivia, f.agent, nil, 201); err == nil {
		t.Error("a page of 201 credentials was listed")
	}
}

// Whoever may not manage an agent's credentials is refused, before any
// change: an agent hidden from them is not found, word for word as one that
// does not exist.
func TestWhoMayNotManageCredentialsIsRefused(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	validated := f.addAgent(t, "support-bot", "validated")
	held := f.register(t, f.agent, "production")
	breakglass := auth.Principal{ID: f.omar.ID, Kind: auth.Human, Name: "Break-glass", Roles: []string{"operator"}, IsBreakglass: true}
	scoped := f.olivia
	scoped.Scopes = []string{string(authz.PermissionInventoryView)}
	missing := uuid.Must(uuid.NewV7())
	_, _, err := f.creds.List(ctx, f.olivia, missing, nil, 10)
	notFound := refusedWith(t, "a missing agent", err, agentid.NotFound)

	type operation func(caller auth.Principal, agent uuid.UUID) error
	ops := map[string]operation{
		"list": func(c auth.Principal, a uuid.UUID) error { _, _, err := f.creds.List(ctx, c, a, nil, 10); return err },
		"register": func(c auth.Principal, a uuid.UUID) error {
			_, err := f.creds.Register(ctx, c, a, newKey(t).input(), "production", nil)
			return err
		},
		"rotate": func(c auth.Principal, a uuid.UUID) error {
			_, err := f.creds.Rotate(ctx, c, a, held.Thumbprint, newKey(t).input(), nil)
			return err
		},
		"revoke": func(c auth.Principal, a uuid.UUID) error {
			_, err := f.creds.Revoke(ctx, c, a, held.Thumbprint)
			return err
		},
	}
	for opName, op := range ops {
		for name, tt := range map[string]struct {
			caller auth.Principal
			agent  uuid.UUID
			kind   agentid.RefusalKind
		}{
			"the owner of another agent":               {f.otto, f.agent, agentid.Forbidden},
			"the advisory committee":                   {f.alex, f.agent, agentid.Forbidden},
			"an auditor":                               {f.ada, f.agent, agentid.Forbidden},
			"a user, on an active agent":               {f.uma, f.agent, agentid.Forbidden},
			"a user, on an agent hidden from them":     {f.uma, validated, agentid.NotFound},
			"a break-glass session":                    {breakglass, f.agent, agentid.Forbidden},
			"a token without agent.credentials.manage": {scoped, f.agent, agentid.Forbidden},
			"anyone, on an agent that does not exist":  {f.omar, missing, agentid.NotFound},
		} {
			detail := refusedWith(t, opName+", "+name, op(tt.caller, tt.agent), tt.kind)
			if tt.kind == agentid.NotFound && detail != notFound {
				t.Errorf("%s, %s: %q, want %q", opName, name, detail, notFound)
			}
		}
	}
	// A service account only revokes.
	for _, opName := range []string{"list", "register", "rotate"} {
		detail := refusedWith(t, opName+", a service account", ops[opName](f.bot, f.agent), agentid.Forbidden)
		if detail != "only a person may "+opName+" an agent's credentials: a service account may only revoke one" {
			t.Errorf("%s, a service account: %q", opName, detail)
		}
	}
	if n := len(f.events(t, "whitetower.credential.registered.v1")); n != 1 {
		t.Errorf("%d credentials registered, want only the one held", n)
	}
	if n := len(f.events(t, "whitetower.credential.revoked.v1")); n != 0 {
		t.Errorf("%d credentials revoked", n)
	}
	revoked, err := f.creds.Revoke(ctx, f.bot, f.agent, held.Thumbprint)
	if err != nil || revoked.RevokedBy == nil || revoked.RevokedBy.Type != "service_account" {
		t.Fatalf("a service account's revocation %+v, %v", revoked, err)
	}
	if e := f.events(t, "whitetower.credential.revoked.v1"); len(e) != 1 || e[0].Data.Actor["type"] != "service_account" || e[0].Data.Actor["id"] != f.bot.ID {
		t.Errorf("revoked events %+v", e)
	}
	// A token whose scopes hold the permission is allowed.
	scoped.Scopes = []string{string(authz.PermissionAgentCredentialsManage)}
	if _, err := f.creds.Register(ctx, scoped, f.agent, newKey(t).input(), "production", nil); err != nil {
		t.Errorf("a token with agent.credentials.manage: %v", err)
	}
}

// Plan P1-05, decision 11: only an agent in which a token can be, or has
// been, issued takes a new credential.
func TestOnlyAgentsInServiceTakeNewCredentials(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for _, state := range []string{"draft", "proposed", "rejected", "retired", "validated", "ready", "active", "suspended"} {
		agent := f.addAgent(t, "agent-"+state, state)
		held := uuid.Must(uuid.NewV7())
		f.exec(t, `INSERT INTO whitetower.machine_credentials (id, agent_id, key_id, public_jwk, algorithm, thumbprint,
			  environment, created_by, created_at)
			VALUES ($1, $2, $3, '{"kty": "OKP", "crv": "Ed25519", "x": "unchecked"}', 'EdDSA', $3, 'production', $4, $5)`,
			held, agent, base64.RawURLEncoding.EncodeToString(held[:])+"AAAAAAAAAAAAAAAAAAAAA", uuid.MustParse(f.omar.ID), epoch)
		thumbprint := base64.RawURLEncoding.EncodeToString(held[:]) + "AAAAAAAAAAAAAAAAAAAAA"
		_, regErr := f.creds.Register(ctx, f.omar, agent, newKey(t).input(), "production", nil)
		_, rotErr := f.creds.Rotate(ctx, f.omar, agent, thumbprint, newKey(t).input(), nil)
		switch state {
		case "validated", "ready", "active", "suspended":
			if regErr != nil || rotErr != nil {
				t.Errorf("a %s agent: register %v, rotate %v", state, regErr, rotErr)
			}
		default:
			for name, err := range map[string]error{"register": regErr, "rotate": rotErr} {
				detail := refusedWith(t, state+", "+name, err, agentid.Conflict)
				if detail != "a "+state+" agent takes no new credential: it must be validated, ready, active or suspended" {
					t.Errorf("%s, %s: %q", state, name, detail)
				}
			}
			// A revocation only restricts: it is allowed in any state.
			if _, err := f.creds.Revoke(ctx, f.omar, agent, thumbprint); err != nil {
				t.Errorf("a %s agent: revoke %v", state, err)
			}
		}
	}
}

func TestAnAgentHasAtMostTenActiveCredentials(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	var held []*agentid.Credential
	for range 10 {
		held = append(held, f.register(t, f.agent, "production"))
	}
	_, err := f.creds.Register(ctx, f.olivia, f.agent, newKey(t).input(), "production", nil)
	if detail := refusedWith(t, "an eleventh credential", err, agentid.Conflict); detail != "the agent has 10 active credentials, the most it may have: revoke one first" {
		t.Errorf("an eleventh credential: %q", detail)
	}
	// A rotation replaces one, and is never refused for the bound.
	if _, err := f.creds.Rotate(ctx, f.olivia, f.agent, held[0].Thumbprint, newKey(t).input(), nil); err != nil {
		t.Fatalf("a rotation at the bound: %v", err)
	}
	if _, err := f.creds.Revoke(ctx, f.olivia, f.agent, held[1].Thumbprint); err != nil {
		t.Fatal(err)
	}
	f.register(t, f.agent, "production")
	if n := f.count(t, `SELECT count(*) FROM whitetower.machine_credentials WHERE agent_id = $1 AND status = 'active'`, f.agent); n != 10 {
		t.Errorf("%d active credentials, want 10", n)
	}
}

// A key is registered once, ever: not twice for one agent, not for another
// agent, not again once revoked.
func TestAKeyIsRegisteredOnce(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	other := f.addAgent(t, "support-bot", "active")
	k := newKey(t)
	first, err := f.creds.Register(ctx, f.olivia, f.agent, k.input(), "production", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "this key is registered already, as a credential of this agent or another: register a new key"
	try := func(name string, agent uuid.UUID) {
		_, err := f.creds.Register(ctx, f.olivia, agent, k.input(), "production", nil)
		if detail := refusedWith(t, name, err, agentid.Conflict); detail != want {
			t.Errorf("%s: %q", name, detail)
		}
	}
	try("the same agent", f.agent)
	try("another agent", other)
	if _, err := f.creds.Revoke(ctx, f.olivia, f.agent, first.Thumbprint); err != nil {
		t.Fatal(err)
	}
	try("once revoked", f.agent)
	if n := len(f.events(t, "whitetower.credential.registered.v1")); n != 1 {
		t.Errorf("%d registrations recorded", n)
	}
}

// What a registration is given is checked before anything is stored: a
// private key is never accepted.
func TestARegistrationRefusesWhatItCannotStore(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	privatePEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	past := epoch.Add(-time.Second)
	for name, tt := range map[string]struct {
		key         agentid.KeyInput
		environment string
		expires     *time.Time
		want        string
	}{
		"a PEM private key": {agentid.KeyInput{PEM: &privatePEM}, "production", nil, "a private key (a PEM PRIVATE KEY block)"},
		"a JWK private key": {
			agentid.KeyInput{JWK: map[string]any{"kty": "EC", "crv": "P-256", "x": "x", "y": "y", "d": "d"}},
			"production", nil, "a private key (the JWK holds d)",
		},
		"no key":                  {agentid.KeyInput{}, "production", nil, "a public key is required, as jwk or as pem"},
		"no environment":          {newKey(t).input(), "", nil, "environment must be production or non_production"},
		"another environment":     {newKey(t).input(), "staging", nil, "environment must be production or non_production"},
		"an expiry in the past":   {newKey(t).input(), "production", &past, "expiresAt must be after now"},
		"an expiry that is now":   {newKey(t).input(), "production", &epoch, "expiresAt must be after now"},
		"a JWK and a PEM at once": {agentid.KeyInput{JWK: newKey(t).jwk, PEM: new(newEdKey(t).pem)}, "production", nil, "give the public key once"},
	} {
		_, err := f.creds.Register(ctx, f.olivia, f.agent, tt.key, tt.environment, tt.expires)
		if detail := refusedWith(t, name, err, agentid.Invalid); !strings.HasPrefix(detail, tt.want) {
			t.Errorf("%s: %q, want %q", name, detail, tt.want)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.machine_credentials`); n != 0 {
		t.Errorf("%d credentials stored", n)
	}
}

func TestACredentialIsRevokedOnce(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	held := f.register(t, f.agent, "production")
	f.clk.Advance(time.Hour)
	got, err := f.creds.Revoke(ctx, f.dave, f.agent, held.Thumbprint)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "revoked" || got.RevokedAt == nil || !got.RevokedAt.Equal(epoch.Add(time.Hour)) || got.RevocationReason != "revoked" ||
		got.RevokedBy == nil || *got.RevokedBy != (agentid.Actor{Type: "human", ID: uuid.MustParse(f.dave.ID), DisplayName: "Dave Delegate"}) {
		t.Fatalf("revoked credential %+v", got)
	}
	revoked := f.events(t, "whitetower.credential.revoked.v1")
	if len(revoked) != 1 || revoked[0].Subject != f.agent.String() || revoked[0].Data.Thumbprint != held.Thumbprint ||
		revoked[0].Data.Reason != "revoked" || revoked[0].Data.ReplacedBy != "" || revoked[0].Data.Actor["id"] != f.dave.ID ||
		revoked[0].Data.Holder["id"] != f.agent.String() {
		t.Fatalf("revoked events %+v", revoked)
	}
	_, err = f.creds.Revoke(ctx, f.olivia, f.agent, held.Thumbprint)
	if detail := refusedWith(t, "a second revocation", err, agentid.Conflict); detail != "the credential is revoked already" {
		t.Errorf("a second revocation: %q", detail)
	}
	// A thumbprint that no credential of this agent has, another agent's
	// included, is not found.
	other := f.addAgent(t, "support-bot", "active")
	theirs := f.register(t, other, "production")
	for name, thumbprint := range map[string]string{"unknown": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "another agent's": theirs.Thumbprint} {
		_, err := f.creds.Revoke(ctx, f.olivia, f.agent, thumbprint)
		if detail := refusedWith(t, name, err, agentid.NotFound); detail != "the agent has no credential with this thumbprint" {
			t.Errorf("%s: %q", name, detail)
		}
	}
	if n := len(f.events(t, "whitetower.credential.revoked.v1")); n != 1 {
		t.Errorf("%d revocations recorded", n)
	}
}

// Plan P1-05, decision 12: a rotation registers the new key and revokes the
// old one in one change, linked in the audit log, and keeps its environment.
func TestARotationReplacesACredentialInOneChange(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	old := f.register(t, f.agent, "non_production")
	expires := epoch.Add(24 * time.Hour)
	f.clk.Advance(time.Minute)
	got, err := f.creds.Rotate(ctx, f.omar, f.agent, old.Thumbprint, newEdKey(t).input(), &expires)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "active" || got.Environment != "non_production" || got.Algorithm != "EdDSA" || got.Thumbprint == old.Thumbprint ||
		got.ExpiresAt == nil || !got.ExpiresAt.Equal(expires) {
		t.Fatalf("new credential %+v", got)
	}
	list, _, err := f.creds.List(ctx, f.olivia, f.agent, nil, 10)
	if err != nil || len(list) != 2 || list[1].Thumbprint != old.Thumbprint || list[1].Status != "revoked" || list[1].RevocationReason != "rotated" {
		t.Fatalf("credentials %+v, %v", list, err)
	}
	registered, revoked := f.events(t, "whitetower.credential.registered.v1"), f.events(t, "whitetower.credential.revoked.v1")
	if len(registered) != 2 || registered[1].Data.Thumbprint != got.Thumbprint || registered[1].Data.Replaces != old.Thumbprint ||
		registered[1].Data.Environment != "non_production" || registered[1].Data.Actor["id"] != f.omar.ID {
		t.Fatalf("registered events %+v", registered)
	}
	if len(revoked) != 1 || revoked[0].Data.Thumbprint != old.Thumbprint || revoked[0].Data.Reason != "rotated" ||
		revoked[0].Data.ReplacedBy != got.Thumbprint || revoked[0].Data.Actor["id"] != f.omar.ID {
		t.Fatalf("revoked events %+v", revoked)
	}

	// A revoked credential is not rotated, and a rotation to a key that is
	// registered already changes nothing.
	_, err = f.creds.Rotate(ctx, f.olivia, f.agent, old.Thumbprint, newKey(t).input(), nil)
	refusedWith(t, "rotating a revoked credential", err, agentid.Conflict)
	again := newKey(t)
	f.register(t, f.agent, "production")
	if _, err := f.creds.Register(ctx, f.olivia, f.addAgent(t, "support-bot", "active"), again.input(), "production", nil); err != nil {
		t.Fatal(err)
	}
	_, err = f.creds.Rotate(ctx, f.olivia, f.agent, got.Thumbprint, again.input(), nil)
	refusedWith(t, "rotating to a key registered already", err, agentid.Conflict)
	if n := f.count(t, `SELECT count(*) FROM whitetower.machine_credentials WHERE thumbprint = $1 AND status = 'active'`, got.Thumbprint); n != 1 {
		t.Error("a refused rotation revoked the credential")
	}
}

// Plan P1-05, decision 8: every module credential carries an environment,
// and only an approved module takes one, from a person who manages modules.
func TestAnApprovedModuleTakesCredentialsWithAnEnvironment(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	approved := f.addModule(t, "k8s-guard", "approved")
	got, err := f.creds.RegisterForModule(ctx, f.omar, approved, newKey(t).input(), "production", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Environment != "production" || got.Status != "active" {
		t.Fatalf("credential %+v", got)
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.machine_credentials WHERE module_id = $1 AND agent_id IS NULL`, approved); n != 1 {
		t.Fatalf("%d credentials of the module", n)
	}
	registered := f.events(t, "whitetower.credential.registered.v1")
	if len(registered) != 1 || registered[0].Subject != "" || registered[0].Data.Holder["type"] != "module" ||
		registered[0].Data.Holder["id"] != approved.String() || registered[0].Data.Environment != "production" {
		t.Fatalf("registered events %+v", registered)
	}
	for name, tt := range map[string]struct {
		caller      auth.Principal
		module      uuid.UUID
		environment string
		kind        agentid.RefusalKind
	}{
		"no environment":                {f.omar, approved, "", agentid.Invalid},
		"a module waiting for approval": {f.omar, f.addModule(t, "pending-guard", "pending"), "production", agentid.Conflict},
		"a revoked module":              {f.omar, f.addModule(t, "revoked-guard", "revoked"), "production", agentid.Conflict},
		"a module that does not exist":  {f.omar, uuid.Must(uuid.NewV7()), "production", agentid.NotFound},
		"an agent's owner":              {f.olivia, approved, "production", agentid.Forbidden},
		"a service account":             {f.bot, approved, "production", agentid.Forbidden},
		"an enforcement point that runs as its agent": {
			f.omar, f.addModuleAs(t, "embedded-ep", "approved", "agent"), "production", agentid.Conflict,
		},
	} {
		_, err := f.creds.RegisterForModule(ctx, tt.caller, tt.module, newKey(t).input(), tt.environment, nil)
		refusedWith(t, name, err, tt.kind)
	}
}

// impatient returns the credentials on connections that wait at most 200 ms
// for a lock.
func (f *fixture) impatient(t *testing.T) *agentid.Credentials {
	t.Helper()
	opts := f.opts
	opts.DB = f.impatientPool(t)
	return agentid.New(opts)
}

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

// lockTimedOut reports whether err is a lock that a 200 ms lock timeout
// gave up on.
func lockTimedOut(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "55P03"
}

// advisoryLock is the statement that takes the advisory lock of a holder's
// credentials, as the credentials take it: class "WTcr", and the FNV-1a hash
// of the holder's ID.
func advisoryLock(id uuid.UUID) string {
	h := fnv.New32a()
	_, _ = h.Write(id[:])
	return fmt.Sprintf("SELECT pg_advisory_xact_lock(%d, %d)", 0x57546372, int32(h.Sum32())) //nolint:gosec // G115: as the credentials wrap it
}

// lockWaits counts the sessions of the test's database that wait for a
// lock.
func (f *fixture) lockWaits(t *testing.T) int {
	t.Helper()
	return f.count(t, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`)
}

// awaitLockWaits waits until n sessions of the test's database wait for a
// lock.
func (f *fixture) awaitLockWaits(t *testing.T, n int) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); f.lockWaits(t) < n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d sessions never waited for a lock", n)
		}
	}
}

// The design of the halt path, section 2, and plan P1-05, decision 7b: a
// caller whom the credentials refuse takes no lock, so that a stream of
// refused requests holds nothing; the allowed caller waits for the agent's
// advisory lock.
func TestARefusedCallerTakesNoLock(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	held := f.register(t, f.agent, "production")
	draft := f.addAgent(t, "draft-bot", "draft")
	impatient := f.impatient(t)
	f.holding(t, advisoryLock(f.agent), advisoryLock(draft),
		"SELECT 1 FROM whitetower.agents FOR UPDATE", "SELECT 1 FROM whitetower.machine_credentials FOR UPDATE")
	for name, tt := range map[string]struct {
		caller auth.Principal
		agent  uuid.UUID
		op     string
		kind   agentid.RefusalKind
	}{
		"another owner registers":      {f.otto, f.agent, "register", agentid.Forbidden},
		"another owner revokes":        {f.otto, f.agent, "revoke", agentid.Forbidden},
		"a user, on a hidden agent":    {f.uma, draft, "register", agentid.NotFound},
		"a service account registers":  {f.bot, f.agent, "register", agentid.Forbidden},
		"a service account rotates":    {f.bot, f.agent, "rotate", agentid.Forbidden},
		"the advisory committee lists": {f.alex, f.agent, "list", agentid.Forbidden},
		"an owner, on a draft":         {f.olivia, draft, "register", agentid.Conflict},
		"an owner, with a private key": {f.olivia, f.agent, "register private", agentid.Invalid},
	} {
		var err error
		switch tt.op {
		case "register":
			_, err = impatient.Register(ctx, tt.caller, tt.agent, newKey(t).input(), "production", nil)
		case "register private":
			_, err = impatient.Register(ctx, tt.caller, tt.agent, agentid.KeyInput{JWK: map[string]any{"kty": "OKP", "d": "secret"}}, "production", nil)
		case "rotate":
			_, err = impatient.Rotate(ctx, tt.caller, tt.agent, held.Thumbprint, newKey(t).input(), nil)
		case "revoke":
			_, err = impatient.Revoke(ctx, tt.caller, tt.agent, held.Thumbprint)
		case "list":
			_, _, err = impatient.List(ctx, tt.caller, tt.agent, nil, 10)
		}
		refusedWith(t, name, err, tt.kind)
	}
	// The allowed callers wait for the agent's advisory lock, and time out.
	if _, err := impatient.Register(ctx, f.olivia, f.agent, newKey(t).input(), "production", nil); !lockTimedOut(err) {
		t.Errorf("the owner's registration while the agent's credentials are held: %v, want a lock timeout", err)
	}
	if _, err := impatient.Revoke(ctx, f.bot, f.agent, held.Thumbprint); !lockTimedOut(err) {
		t.Errorf("a service account's revocation while the agent's credentials are held: %v, want a lock timeout", err)
	}
}

// Plan P1-05, decision 7b: a credential writer never locks the agent's row
// nor its governance state, so that a halt, which locks both and takes the
// version counter, never waits for one. The registration below holds its
// transaction open, waiting for another registration of the same key, while
// a halt of its agent goes through on connections that wait at most 200 ms
// for a lock.
func TestAHaltNeverWaitsForACredentialWriter(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	other := f.addAgent(t, "support-bot", "active")
	k := newKey(t)
	// Another session registers the key for the other agent, and keeps its
	// transaction open: the registration of the same key waits for it,
	// inside its own transaction, after its locks and reads.
	jwk, err := json.Marshal(k.jwk)
	if err != nil {
		t.Fatal(err)
	}
	thumbprint := thumbprintOf(t, k)
	release := f.holding(t, fmt.Sprintf(`INSERT INTO whitetower.machine_credentials (id, agent_id, key_id, public_jwk,
		  algorithm, thumbprint, environment, created_by)
		VALUES ('%s', '%s', '%s', '%s', 'ES256', '%s', 'production', '%s')`,
		uuid.Must(uuid.NewV7()), other, thumbprint, jwk, thumbprint, f.omar.ID))
	done := make(chan error, 1)
	go func() {
		_, err := f.creds.Register(ctx, f.olivia, f.agent, k.input(), "production", nil)
		done <- err
	}()
	f.awaitLockWaits(t, 1)

	// The halt: the agent's row and its governance state, then the version
	// counter, a new version of the agent's row, the halt and its state.
	impatient := f.impatientPool(t)
	halt := uuid.Must(uuid.NewV7())
	err = impatient.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		for _, stmt := range []string{
			`SELECT 1 FROM whitetower.agents WHERE id = $1 FOR NO KEY UPDATE`,
			`SELECT 1 FROM whitetower.governance_state WHERE agent_id = $1 FOR NO KEY UPDATE`,
			`UPDATE whitetower.agents SET version = version + 1 WHERE id = $1`,
		} {
			if _, err := tx.Exec(ctx, stmt, f.agent); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO whitetower.halts (id, scope, agent_id, reason, issued_by_type, issued_by, state_version)
			VALUES ($1, 'agent', $2, 'Leaking data.', 'human', $3, whitetower.next_governance_version())`,
			halt, f.agent, uuid.MustParse(f.omar.ID)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE whitetower.governance_state SET run_state = 'halted', agent_halt_ids = ARRAY[$2::uuid],
			state_version = whitetower.next_governance_version() WHERE agent_id = $1`, f.agent, halt)
		return err
	})
	if err != nil {
		t.Fatalf("the halt waited for the credential writer: %v", err)
	}
	// The other session gives its registration up: the waiting one goes on.
	release()
	if err := <-done; err != nil {
		t.Fatalf("the waiting registration: %v", err)
	}
}

// thumbprintOf is the thumbprint of a key that a test registers, as the
// credentials compute it.
func thumbprintOf(t *testing.T, k key) string {
	t.Helper()
	coordinate := func(name string) []byte {
		s, _ := k.jwk[name].(string)
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	ec, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, coordinate("x")...), coordinate("y")...))
	if err != nil {
		t.Fatal(err)
	}
	thumbprint, err := keys.Thumbprint(ec)
	if err != nil {
		t.Fatal(err)
	}
	return thumbprint
}

// A writer reads, under the holder's lock, only on its transaction's
// connection: with a pool of two connections, both held by writers that wait
// for the agent's lock, the writer that gets the lock needs no third
// connection, and every writer finishes. A writer that asked the pool for a
// second connection inside its transaction would leave them all waiting
// until their deadline, and with them whatever else shares the pool, halts
// included until plan P1-08 gives them their own.
func TestConcurrentWritersOfOneAgentNeedNoSecondConnection(t *testing.T) {
	f := setup(t)
	held := f.register(t, f.agent, "production")
	cfg := f.database.Config
	cfg.MaxConnections = 2
	small, err := db.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(small.Close)
	opts := f.opts
	opts.DB = small
	opts.Agents = inventory.New(inventory.Options{DB: small, Clock: f.clk, HaltCoverage: inventory.NoHaltCoverage{}})
	creds := agentid.New(opts)

	release := f.holding(t, advisoryLock(f.agent))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 3)
	for _, write := range []func() error{
		func() error {
			_, err := creds.Register(ctx, f.olivia, f.agent, newKey(t).input(), "production", nil)
			return err
		},
		func() error {
			_, err := creds.Register(ctx, f.omar, f.agent, newKey(t).input(), "production", nil)
			return err
		},
		func() error {
			_, err := creds.Revoke(ctx, f.dave, f.agent, held.Thumbprint)
			return err
		},
	} {
		go func() { done <- write() }()
	}
	// Both connections of the pool wait for the agent's lock; the third
	// writer waits for a connection.
	f.awaitLockWaits(t, 2)
	release()
	for range 3 {
		if err := <-done; err != nil {
			t.Errorf("a writer: %v", err)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.machine_credentials WHERE agent_id = $1 AND status = 'active'`, f.agent); n != 2 {
		t.Errorf("%d active credentials, want the two registered", n)
	}
}

// Plan P1-05, decision 7b: the registrations of one agent take turns on its
// advisory lock, so that together they never pass the bound of its active
// credentials.
func TestRegistrationsOfOneAgentTakeTurns(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for range 9 {
		f.register(t, f.agent, "production")
	}
	release := f.holding(t, advisoryLock(f.agent))
	done := make(chan error, 2)
	for _, caller := range []auth.Principal{f.olivia, f.omar} {
		k := newKey(t)
		go func() {
			_, err := f.creds.Register(ctx, caller, f.agent, k.input(), "production", nil)
			done <- err
		}()
	}
	f.awaitLockWaits(t, 2)
	release()
	first, second := <-done, <-done
	if (first == nil) == (second == nil) {
		t.Fatalf("registrations at the bound: %v and %v, want one refused", first, second)
	}
	if n := f.count(t, `SELECT count(*) FROM whitetower.machine_credentials WHERE agent_id = $1 AND status = 'active'`, f.agent); n != 10 {
		t.Errorf("%d active credentials, want 10", n)
	}
}
