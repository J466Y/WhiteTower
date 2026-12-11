package modules

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/modules/modulesdb"
	"github.com/J466Y/WhiteTower/internal/platform/auth"
	"github.com/J466Y/WhiteTower/internal/platform/db"
)

// Register registers a module with its first manifest, read from body,
// both pending until a person approves the manifest. The module takes the
// manifest's name, identity and agents. A name registered already is
// refused, and so is a registration while maxPendingModules wait.
func (m *Modules) Register(ctx context.Context, caller auth.Principal, body io.Reader) (*Module, *Manifest, error) {
	by, err := m.may(ctx, caller, "register a module")
	if err != nil {
		return nil, nil, err
	}
	man, err := m.read(body)
	if err != nil {
		return nil, nil, err
	}
	q := modulesdb.New(m.db)
	if err := canRegister(ctx, q, man.doc.Metadata.Name); err != nil {
		return nil, nil, err
	}
	moduleID, err := uuid.NewV7()
	if err != nil {
		return nil, nil, fmt.Errorf("generating the module's ID: %w", err)
	}
	var manifestID uuid.UUID
	err = m.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := modulesdb.New(tx)
		if err := q.LockPendingModules(ctx, pendingLockClass); err != nil {
			return fmt.Errorf("locking the pending modules: %w", err)
		}
		// Another registration may have committed before the lock.
		if err := canRegister(ctx, q, man.doc.Metadata.Name); err != nil {
			return err
		}
		at := m.clk.Now().UTC()
		err := q.InsertModule(ctx, modulesdb.InsertModuleParams{
			ID: moduleID, Slug: man.doc.Metadata.Name, Identity: man.doc.Spec.Identity, Agents: man.doc.Spec.Agents,
			RegisteredBy: by, RegisteredAt: at,
		})
		if err != nil {
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
				return nameTaken()
			}
			return fmt.Errorf("registering the module: %w", err)
		}
		mod := modulesdb.ModuleStateRow{Slug: man.doc.Metadata.Name, Identity: man.doc.Spec.Identity, Agents: man.doc.Spec.Agents, Status: "pending"}
		manifestID, err = m.insertManifest(ctx, tx, moduleID, mod, man, by)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	mod, err := m.get(ctx, moduleID)
	if err != nil {
		return nil, nil, err
	}
	got, err := m.getManifest(ctx, moduleID, manifestID)
	if err != nil {
		return nil, nil, err
	}
	got.Canonical = nil
	return mod, got, nil
}

// Upload uploads a new manifest of the module, read from body, pending
// until a person approves it (MAN-3). It must declare the module's name,
// identity and agents, and be new to the module, within the module's
// bounds.
func (m *Modules) Upload(ctx context.Context, caller auth.Principal, moduleID uuid.UUID, body io.Reader) (*Manifest, error) {
	by, err := m.may(ctx, caller, "upload a module's manifest")
	if err != nil {
		return nil, err
	}
	man, err := m.read(body)
	if err != nil {
		return nil, err
	}
	q := modulesdb.New(m.db)
	mod, err := moduleState(ctx, q, moduleID)
	if err != nil {
		return nil, err
	}
	if err := canUpload(ctx, q, moduleID, mod, man); err != nil {
		return nil, err
	}
	var manifestID uuid.UUID
	err = m.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := modulesdb.New(tx)
		mod, err := lockModule(ctx, q, moduleID)
		if err != nil {
			return err
		}
		if err := canUpload(ctx, q, moduleID, mod, man); err != nil {
			return err
		}
		manifestID, err = m.insertManifest(ctx, tx, moduleID, mod, man, by)
		return err
	})
	if err != nil {
		return nil, err
	}
	got, err := m.getManifest(ctx, moduleID, manifestID)
	if err != nil {
		return nil, err
	}
	got.Canonical = nil
	return got, nil
}

// Approve approves a pending manifest of the module. The approval of a
// module's first manifest approves the module. In the MVP the person who
// uploaded the manifest may approve it; from Phase 2 another person must
// (R-19).
func (m *Modules) Approve(ctx context.Context, caller auth.Principal, moduleID, manifestID uuid.UUID) (*Manifest, error) {
	return m.decide(ctx, caller, moduleID, manifestID, "approved")
}

// Decline declines a pending manifest of the module, for good.
func (m *Modules) Decline(ctx context.Context, caller auth.Principal, moduleID, manifestID uuid.UUID) (*Manifest, error) {
	return m.decide(ctx, caller, moduleID, manifestID, "declined")
}

// Retire retires an approved manifest of the module, for good.
func (m *Modules) Retire(ctx context.Context, caller auth.Principal, moduleID, manifestID uuid.UUID) (*Manifest, error) {
	return m.decide(ctx, caller, moduleID, manifestID, "retired")
}

// verbs are what each change of a manifest is called, and the status that
// the manifest must have for it.
var verbs = map[string]struct{ verb, from string }{
	"approved": {"approve", "pending"},
	"declined": {"decline", "pending"},
	"retired":  {"retire", "approved"},
}

// decide approves, declines or retires a manifest of the module, as change
// says.
func (m *Modules) decide(ctx context.Context, caller auth.Principal, moduleID, manifestID uuid.UUID, change string) (*Manifest, error) {
	v := verbs[change]
	by, err := m.may(ctx, caller, v.verb+" a module's manifest")
	if err != nil {
		return nil, err
	}
	q := modulesdb.New(m.db)
	mod, err := moduleState(ctx, q, moduleID)
	if err != nil {
		return nil, err
	}
	if _, err := canDecide(ctx, q, moduleID, manifestID, mod, change, v.from); err != nil {
		return nil, err
	}
	err = m.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := modulesdb.New(tx)
		mod, err := lockModule(ctx, q, moduleID)
		if err != nil {
			return err
		}
		man, err := canDecide(ctx, q, moduleID, manifestID, mod, change, v.from)
		if err != nil {
			return err
		}
		at := m.clk.Now().UTC()
		var n int64
		if change == "retired" {
			n, err = q.RetireManifest(ctx, modulesdb.RetireManifestParams{By: by, At: at, ID: manifestID})
		} else {
			n, err = q.DecideManifest(ctx, modulesdb.DecideManifestParams{Status: change, By: by, At: at, ID: manifestID})
		}
		switch {
		case err != nil:
			return fmt.Errorf("changing the manifest: %w", err)
		case n == 0:
			// The module's row keeps every other writer out, so nothing
			// changed the manifest since it was read.
			return fmt.Errorf("changing the manifest %s: it was not %s", manifestID, v.from)
		}
		if change == "approved" && mod.Status == "pending" {
			if _, err := q.ApproveModule(ctx, modulesdb.ApproveModuleParams{By: by, At: at, ID: moduleID}); err != nil {
				return fmt.Errorf("approving the module: %w", err)
			}
			mod.Status = "approved"
		}
		return m.recordManifest(ctx, tx, change, moduleID, mod, manifestID, man.Sha256, man.ModuleVersion, by)
	})
	if err != nil {
		return nil, err
	}
	got, err := m.getManifest(ctx, moduleID, manifestID)
	if err != nil {
		return nil, err
	}
	got.Canonical = nil
	return got, nil
}

// Revoke revokes the module at once and for good (MAN-4): in the same
// transaction, its credentials are revoked, its approved manifests retired
// and its pending manifests declined.
func (m *Modules) Revoke(ctx context.Context, caller auth.Principal, moduleID uuid.UUID) (*Module, error) {
	by, err := m.may(ctx, caller, "revoke a module")
	if err != nil {
		return nil, err
	}
	mod, err := moduleState(ctx, modulesdb.New(m.db), moduleID)
	if err != nil {
		return nil, err
	}
	if err := notRevoked(mod); err != nil {
		return nil, err
	}
	err = m.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := modulesdb.New(tx)
		mod, err := lockModule(ctx, q, moduleID)
		if err != nil {
			return err
		}
		if err := notRevoked(mod); err != nil {
			return err
		}
		at := m.clk.Now().UTC()
		if err := m.credentials.RevokeModule(ctx, tx, moduleID, by, at); err != nil {
			return err
		}
		retired, err := q.RetireModuleManifests(ctx, modulesdb.RetireModuleManifestsParams{By: by, At: at, ModuleID: moduleID})
		if err != nil {
			return fmt.Errorf("retiring the module's manifests: %w", err)
		}
		declined, err := q.DeclineModuleManifests(ctx, modulesdb.DeclineModuleManifestsParams{By: by, At: at, ModuleID: moduleID})
		if err != nil {
			return fmt.Errorf("declining the module's manifests: %w", err)
		}
		if _, err := q.RevokeModule(ctx, modulesdb.RevokeModuleParams{By: by, At: at, ID: moduleID}); err != nil {
			return fmt.Errorf("revoking the module: %w", err)
		}
		data := map[string]any{
			"module":            map[string]any{"id": moduleID.String(), "slug": mod.Slug},
			"manifests_retired": hashes(retired), "manifests_declined": hashes(declined),
			"actor": map[string]any{"type": "human", "id": by.String()},
		}
		if err := m.writer.Record(ctx, tx, audit.Event{Type: "whitetower.module.revoked.v1", Data: data}); err != nil {
			return fmt.Errorf("recording the revocation: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return m.get(ctx, moduleID)
}

// insertManifest records a pending manifest of the module, under the
// module's row or the pending modules' lock, and its event.
func (m *Modules) insertManifest(ctx context.Context, tx *db.Tx, moduleID uuid.UUID, mod modulesdb.ModuleStateRow, man *parsed, by uuid.UUID) (uuid.UUID, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.Nil, fmt.Errorf("generating the manifest's ID: %w", err)
	}
	d := man.doc
	err = modulesdb.New(tx).InsertManifest(ctx, modulesdb.InsertManifestParams{
		ID: id, ModuleID: moduleID, Sha256: man.sha256, Canonical: man.canonical, ModuleVersion: d.Metadata.Version,
		DisplayName: d.Metadata.DisplayName, Vendor: d.Metadata.Vendor, Capabilities: d.capabilities(),
		ContractVersions: d.Spec.ContractVersions, Emits: emitsOf(d), UploadedBy: by, UploadedAt: m.clk.Now().UTC(),
	})
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return uuid.Nil, manifestTaken()
		}
		return uuid.Nil, fmt.Errorf("recording the manifest: %w", err)
	}
	return id, m.recordManifest(ctx, tx, "uploaded", moduleID, mod, id, man.sha256, d.Metadata.Version, by)
}

// recordManifest records a change of a manifest, with the module's status
// after it.
func (m *Modules) recordManifest(ctx context.Context, tx *db.Tx, change string, moduleID uuid.UUID, mod modulesdb.ModuleStateRow, manifestID uuid.UUID, sum []byte, version string, by uuid.UUID) error {
	data := map[string]any{
		"change":        change,
		"module":        map[string]any{"id": moduleID.String(), "slug": mod.Slug},
		"module_status": mod.Status,
		"manifest":      map[string]any{"id": manifestID.String(), "sha256": hex.EncodeToString(sum), "version": version},
		"actor":         map[string]any{"type": "human", "id": by.String()},
	}
	if err := m.writer.Record(ctx, tx, audit.Event{Type: "whitetower.module.manifest_changed.v1", Data: data}); err != nil {
		return fmt.Errorf("recording the manifest: %w", err)
	}
	return nil
}

// moduleState reads the module without a lock, and refuses one that does
// not exist.
func moduleState(ctx context.Context, q *modulesdb.Queries, id uuid.UUID) (modulesdb.ModuleStateRow, error) {
	mod, err := q.ModuleState(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return mod, refuse(NotFound, "no module has this ID")
	}
	if err != nil {
		return mod, fmt.Errorf("reading the module: %w", err)
	}
	return mod, nil
}

// lockModule locks the module's row until tx ends, and returns its state.
func lockModule(ctx context.Context, q *modulesdb.Queries, id uuid.UUID) (modulesdb.ModuleStateRow, error) {
	row, err := q.LockModule(ctx, id)
	if err != nil {
		// A module is never deleted, so the row read before is there.
		return modulesdb.ModuleStateRow{}, fmt.Errorf("locking the module: %w", err)
	}
	return modulesdb.ModuleStateRow(row), nil
}

// canRegister refuses a registration of a name taken already, or while
// maxPendingModules wait.
func canRegister(ctx context.Context, q *modulesdb.Queries, slug string) error {
	taken, err := q.SlugTaken(ctx, slug)
	if err != nil {
		return fmt.Errorf("reading the modules: %w", err)
	}
	if taken {
		return nameTaken()
	}
	n, err := q.CountPendingModules(ctx)
	if err != nil {
		return fmt.Errorf("counting the pending modules: %w", err)
	}
	if n >= maxPendingModules {
		return refuse(Conflict, "%d modules wait for approval, the most the deployment takes: approve or revoke some first", maxPendingModules)
	}
	return nil
}

// canUpload refuses a manifest that the module does not take: a revoked
// module, a manifest that declares another name, identity or agents
// (MAN-3), a manifest that the module was given already, or one beyond the
// module's bounds.
func canUpload(ctx context.Context, q *modulesdb.Queries, moduleID uuid.UUID, mod modulesdb.ModuleStateRow, man *parsed) error {
	d := man.doc
	switch {
	case mod.Status == "revoked":
		return refuse(Conflict, "the module is revoked: it takes no manifest")
	case d.Metadata.Name != mod.Slug:
		return refuse(Invalid, "/metadata/name is not the module's name: every manifest of a module declares its name, identity and agents alike (MAN-3)")
	case d.Spec.Identity != mod.Identity:
		return refuse(Invalid, "/spec/identity is not the module's: every manifest of a module declares its name, identity and agents alike (MAN-3)")
	case d.Spec.Agents != mod.Agents:
		return refuse(Invalid, "/spec/agents is not the module's: every manifest of a module declares its name, identity and agents alike (MAN-3)")
	}
	taken, err := q.ManifestTaken(ctx, modulesdb.ManifestTakenParams{ModuleID: moduleID, Sha256: man.sha256})
	if err != nil {
		return fmt.Errorf("reading the module's manifests: %w", err)
	}
	if taken {
		return manifestTaken()
	}
	n, err := q.CountManifests(ctx, moduleID)
	if err != nil {
		return fmt.Errorf("counting the module's manifests: %w", err)
	}
	if n.Pending >= maxPendingManifests {
		return refuse(Conflict, "the module has %d manifests pending, the most it may have: approve or decline one first", maxPendingManifests)
	}
	if n.InForce >= maxInForce {
		return refuse(Conflict, "the module has %d manifests pending or approved, the most it may have: retire or decline one first", maxInForce)
	}
	return nil
}

// canDecide refuses a change of a manifest that does not exist, or whose
// status is not from, and any change of a revoked module's manifests, which
// are final, and returns the manifest's state.
func canDecide(ctx context.Context, q *modulesdb.Queries, moduleID, manifestID uuid.UUID, mod modulesdb.ModuleStateRow, change, from string) (modulesdb.ManifestStateRow, error) {
	man, err := q.ManifestState(ctx, modulesdb.ManifestStateParams{ID: manifestID, ModuleID: moduleID})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return man, refuse(NotFound, "the module has no manifest with this ID")
	case err != nil:
		return man, fmt.Errorf("reading the manifest: %w", err)
	case mod.Status == "revoked":
		return man, refuse(Conflict, "the module is revoked: its manifests are final")
	case man.Status != from:
		return man, refuse(Conflict, "the manifest is %s: only a %s manifest can be %s", man.Status, from, change)
	}
	return man, nil
}

// notRevoked refuses a module revoked already.
func notRevoked(mod modulesdb.ModuleStateRow) error {
	if mod.Status == "revoked" {
		return refuse(Conflict, "the module is revoked already")
	}
	return nil
}

func nameTaken() error {
	return refuse(Conflict, "a module of this name is registered already: a new version of a module is a new manifest of it")
}

func manifestTaken() error {
	return refuse(Conflict, "the module was given this manifest already: a declined or retired manifest never returns, and a change takes a new manifest")
}

// emitsOf is the manifest's emitted types, never nil, since the column
// holds an array.
func emitsOf(d document) []string {
	if d.Spec.Events.Emits == nil {
		return []string{}
	}
	return d.Spec.Events.Emits
}

// hashes writes the hashes of manifests in lowercase hexadecimal, sorted,
// so that an event does not depend on the order of the rows.
func hashes(sums [][]byte) []string {
	out := make([]string, len(sums))
	for i, s := range sums {
		out[i] = hex.EncodeToString(s)
	}
	slices.Sort(out)
	return out
}
