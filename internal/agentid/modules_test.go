package agentid_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// registerForModule registers a new key as a credential of the module, as
// Omar.
func (f *fixture) registerForModule(t *testing.T, module uuid.UUID) *agentid.Credential {
	t.Helper()
	c, err := f.creds.RegisterForModule(context.Background(), f.omar, module, newKey(t).input(), "production", nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Plan P1-07.1, decisions 7 and 9: whoever manages modules lists, revokes
// and rotates a module's credentials, as an agent's owners do an agent's,
// and a service account only revokes one.
func TestAModulesCredentialsAreListedRevokedAndRotated(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	module := f.addModule(t, "k8s-guard", "approved")
	first, second := f.registerForModule(t, module), f.registerForModule(t, module)
	f.register(t, f.agent, "production")

	list, more, err := f.creds.ListForModule(ctx, f.omar, module, nil, 1)
	if err != nil || !more || len(list) != 1 || list[0].Thumbprint != second.Thumbprint {
		t.Fatalf("the first page: %+v, %v, %v", list, more, err)
	}
	list, more, err = f.creds.ListForModule(ctx, f.omar, module, &list[0].ID, 10)
	if err != nil || more || len(list) != 1 || list[0].Thumbprint != first.Thumbprint {
		t.Fatalf("the second page: %+v, %v, %v", list, more, err)
	}

	// A service account revokes a module's credential, since a revocation
	// only restricts.
	revoked, err := f.creds.RevokeForModule(ctx, f.bot, module, first.Thumbprint)
	if err != nil || revoked.Status != "revoked" || revoked.RevocationReason != "revoked" ||
		revoked.RevokedBy == nil || revoked.RevokedBy.Type != "service_account" {
		t.Fatalf("revoked %+v, %v", revoked, err)
	}
	_, err = f.creds.RevokeForModule(ctx, f.omar, module, first.Thumbprint)
	refusedWith(t, "revoking a revoked credential", err, agentid.Conflict)

	rotated, err := f.creds.RotateForModule(ctx, f.omar, module, second.Thumbprint, newKey(t).input(), nil)
	if err != nil || rotated.Status != "active" || rotated.Environment != "production" || rotated.Thumbprint == second.Thumbprint {
		t.Fatalf("rotated %+v, %v", rotated, err)
	}
	events := f.events(t, "whitetower.credential.revoked.v1")
	if last := events[len(events)-1]; last.Subject != "" || last.Data.Holder["type"] != "module" || last.Data.Holder["id"] != module.String() ||
		last.Data.Reason != "rotated" || last.Data.ReplacedBy != rotated.Thumbprint {
		t.Errorf("the rotation's event %+v", last)
	}

	// An agent's ID names no module.
	_, _, err = f.creds.ListForModule(ctx, f.omar, f.agent, nil, 10)
	refusedWith(t, "listing an agent's credentials as a module's", err, agentid.NotFound)

	revokedModule := f.addModule(t, "revoked-guard", "revoked")
	for name, tt := range map[string]struct {
		call func() error
		kind agentid.RefusalKind
	}{
		"a service account lists": {func() error {
			_, _, err := f.creds.ListForModule(ctx, f.bot, module, nil, 10)
			return err
		}, agentid.Forbidden},
		"a service account rotates": {func() error {
			_, err := f.creds.RotateForModule(ctx, f.bot, module, rotated.Thumbprint, newKey(t).input(), nil)
			return err
		}, agentid.Forbidden},
		"an agent's owner revokes": {func() error {
			_, err := f.creds.RevokeForModule(ctx, f.olivia, module, rotated.Thumbprint)
			return err
		}, agentid.Forbidden},
		"a scoped token without module.manage lists": {func() error {
			scoped := f.omar
			scoped.Scopes = []string{"inventory.view"}
			_, _, err := f.creds.ListForModule(ctx, scoped, module, nil, 10)
			return err
		}, agentid.Forbidden},
		"a module that does not exist lists": {func() error {
			_, _, err := f.creds.ListForModule(ctx, f.omar, uuid.Must(uuid.NewV7()), nil, 10)
			return err
		}, agentid.NotFound},
		"a module that does not exist revokes": {func() error {
			_, err := f.creds.RevokeForModule(ctx, f.bot, uuid.Must(uuid.NewV7()), rotated.Thumbprint)
			return err
		}, agentid.NotFound},
		"another module's credential is revoked": {func() error {
			_, err := f.creds.RevokeForModule(ctx, f.omar, revokedModule, rotated.Thumbprint)
			return err
		}, agentid.NotFound},
		"a revoked module rotates": {func() error {
			_, err := f.creds.RotateForModule(ctx, f.omar, revokedModule, rotated.Thumbprint, newKey(t).input(), nil)
			return err
		}, agentid.Conflict},
	} {
		refusedWith(t, name, tt.call(), tt.kind)
	}
}

// MAN-4: a module's revocation revokes every credential it has, in its
// transaction, for the reason module_revoked, and records the end of each.
func TestRevokingAModuleRevokesEveryCredentialOfTheModule(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	module, other := f.addModule(t, "k8s-guard", "approved"), f.addModule(t, "k8s-other", "approved")
	first, second, gone := f.registerForModule(t, module), f.registerForModule(t, module), f.registerForModule(t, module)
	if _, err := f.creds.RevokeForModule(ctx, f.omar, module, gone.Thumbprint); err != nil {
		t.Fatal(err)
	}
	kept := f.registerForModule(t, other)
	agentKept := f.register(t, f.agent, "production")
	f.clk.Advance(time.Hour)
	by := uuid.MustParse(f.omar.ID)
	err := f.pool.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		return agentid.NewRetirement(f.opts.Writer, f.opts.Bus, f.opts.Logger).RevokeModule(ctx, tx, module, by, f.clk.Now().UTC())
	})
	if err != nil {
		t.Fatal(err)
	}
	list, _, err := f.creds.ListForModule(ctx, f.omar, module, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, c := range list {
		reasons[c.Thumbprint] = c.RevocationReason
		if c.RevocationReason == "module_revoked" &&
			(c.RevokedBy == nil || c.RevokedBy.ID != by || !c.RevokedAt.Equal(epoch.Add(time.Hour))) {
			t.Errorf("%s revoked by %+v at %v", c.Thumbprint, c.RevokedBy, c.RevokedAt)
		}
	}
	if reasons[first.Thumbprint] != "module_revoked" || reasons[second.Thumbprint] != "module_revoked" || reasons[gone.Thumbprint] != "revoked" {
		t.Errorf("reasons %v", reasons)
	}
	n := 0
	for _, e := range f.events(t, "whitetower.credential.revoked.v1") {
		if e.Data.Reason != "module_revoked" {
			continue
		}
		n++
		if e.Subject != "" || e.Data.Holder["type"] != "module" || e.Data.Actor["type"] != "human" || e.Data.Actor["id"] != f.omar.ID {
			t.Errorf("event %+v", e)
		}
	}
	if n != 2 {
		t.Errorf("%d revocations recorded for the module, want 2", n)
	}
	for _, c := range []*agentid.Credential{kept, agentKept} {
		if n := f.count(t, `SELECT count(*) FROM whitetower.machine_credentials WHERE thumbprint = $1 AND status = 'active'`, c.Thumbprint); n != 1 {
			t.Errorf("the revocation revoked %s, another holder's credential", c.Thumbprint)
		}
	}
	// Only a module's credential takes the reason (migration 00021).
	_, err = f.pool.Exec(ctx, `UPDATE whitetower.machine_credentials SET status = 'revoked', revoked_at = $2, revoked_by = $3,
		revocation_reason = 'module_revoked' WHERE thumbprint = $1`, agentKept.Thumbprint, epoch, by)
	if err == nil {
		t.Error("an agent's credential took the reason module_revoked")
	}
}
