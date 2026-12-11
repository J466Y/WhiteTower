-- Modules and their manifests (plan P1-07.1, step 3) --------------------------------

-- name: LockPendingModules :exec
-- Takes the transaction-level advisory lock that serializes the
-- registrations of modules, so that the count of pending modules that one
-- reads holds until it commits. Its key is in the two-key form: a class of
-- the modules', and 0.
SELECT pg_advisory_xact_lock(sqlc.arg(class)::int, 0);

-- name: CountPendingModules :one
-- How many modules wait for the approval of their first manifest.
SELECT count(*) FROM whitetower.modules WHERE status = 'pending';

-- name: SlugTaken :one
-- Whether a module of this name is registered, whatever its status.
SELECT EXISTS (SELECT 1 FROM whitetower.modules WHERE slug = $1);

-- name: InsertModule :exec
-- Registers a pending module, at the time given from the application's
-- clock.
INSERT INTO whitetower.modules (id, slug, identity, agents, status, registered_by, registered_at, updated_at)
VALUES (sqlc.arg(id), sqlc.arg(slug), sqlc.arg(identity), sqlc.arg(agents), 'pending', sqlc.arg(registered_by),
  sqlc.arg(registered_at), sqlc.arg(registered_at));

-- name: ModuleState :one
-- The module's name, identity, agents and status, read without a lock.
SELECT slug, identity, agents, status FROM whitetower.modules WHERE id = $1;

-- name: LockModule :one
-- Locks the module's row, which every writer of the module and of its
-- manifests takes first, and returns what ModuleState returns. FOR NO KEY
-- UPDATE lets a credential's insert, which takes KEY SHARE, go on.
SELECT slug, identity, agents, status FROM whitetower.modules WHERE id = $1 FOR NO KEY UPDATE;

-- name: ApproveModule :execrows
-- Approves a pending module, with the approval of its first manifest.
UPDATE whitetower.modules
SET status = 'approved', approved_by = sqlc.arg(by)::uuid, approved_at = sqlc.arg(at)::timestamptz,
  updated_at = sqlc.arg(at)::timestamptz
WHERE id = sqlc.arg(id) AND status = 'pending';

-- name: RevokeModule :execrows
-- Revokes a module that is not revoked already.
UPDATE whitetower.modules
SET status = 'revoked', revoked_by = sqlc.arg(by)::uuid, revoked_at = sqlc.arg(at)::timestamptz,
  updated_at = sqlc.arg(at)::timestamptz
WHERE id = sqlc.arg(id) AND status <> 'revoked';

-- name: GetModule :one
-- A module, with who registered, approved and revoked it.
SELECT m.id, m.slug, m.identity, m.agents, m.status,
  m.registered_at, m.registered_by, rp.kind AS registered_by_kind, rp.display_name AS registered_by_name,
  m.approved_at, m.approved_by, ap.kind AS approved_by_kind, ap.display_name AS approved_by_name,
  m.revoked_at, m.revoked_by, vp.kind AS revoked_by_kind, vp.display_name AS revoked_by_name
FROM whitetower.modules m
JOIN whitetower.principals rp ON rp.id = m.registered_by
LEFT JOIN whitetower.principals ap ON ap.id = m.approved_by
LEFT JOIN whitetower.principals vp ON vp.id = m.revoked_by
WHERE m.id = $1;

-- name: ListModules :many
-- A page of the modules, newest first, before the one given, of the status
-- given, or of any.
SELECT m.id, m.slug, m.identity, m.agents, m.status,
  m.registered_at, m.registered_by, rp.kind AS registered_by_kind, rp.display_name AS registered_by_name,
  m.approved_at, m.approved_by, ap.kind AS approved_by_kind, ap.display_name AS approved_by_name,
  m.revoked_at, m.revoked_by, vp.kind AS revoked_by_kind, vp.display_name AS revoked_by_name
FROM whitetower.modules m
JOIN whitetower.principals rp ON rp.id = m.registered_by
LEFT JOIN whitetower.principals ap ON ap.id = m.approved_by
LEFT JOIN whitetower.principals vp ON vp.id = m.revoked_by
WHERE (sqlc.narg(status)::text IS NULL OR m.status = sqlc.narg(status)::text)
  AND (sqlc.narg(before)::uuid IS NULL OR m.id < sqlc.narg(before)::uuid)
ORDER BY m.id DESC
LIMIT sqlc.arg(page_limit);

-- name: CountManifests :one
-- How many of the module's manifests are pending, and how many are pending
-- or approved: in force.
SELECT count(*) FILTER (WHERE status = 'pending') AS pending,
  count(*) FILTER (WHERE status IN ('pending', 'approved')) AS in_force
FROM whitetower.module_manifests WHERE module_id = $1;

-- name: ManifestTaken :one
-- Whether the module was given a manifest of this hash already, whatever
-- its status.
SELECT EXISTS (
  SELECT 1 FROM whitetower.module_manifests WHERE module_id = sqlc.arg(module_id) AND sha256 = sqlc.arg(sha256)
);

-- name: InsertManifest :exec
-- Records a pending manifest of the module, at the time given from the
-- application's clock.
INSERT INTO whitetower.module_manifests (id, module_id, sha256, canonical, module_version, display_name, vendor,
  capabilities, contract_versions, emits, status, uploaded_by, uploaded_at)
VALUES (sqlc.arg(id), sqlc.arg(module_id), sqlc.arg(sha256), sqlc.arg(canonical), sqlc.arg(module_version),
  sqlc.narg(display_name), sqlc.arg(vendor), sqlc.arg(capabilities), sqlc.arg(contract_versions), sqlc.arg(emits),
  'pending', sqlc.arg(uploaded_by), sqlc.arg(uploaded_at));

-- name: ManifestState :one
-- A manifest of the module: its status, hash and version, as a writer that
-- holds the module's row reads it.
SELECT status, sha256, module_version FROM whitetower.module_manifests
WHERE id = sqlc.arg(id) AND module_id = sqlc.arg(module_id);

-- name: DecideManifest :execrows
-- Approves or declines a pending manifest.
UPDATE whitetower.module_manifests
SET status = sqlc.arg(status)::text, decided_by = sqlc.arg(by)::uuid, decided_at = sqlc.arg(at)::timestamptz
WHERE id = sqlc.arg(id) AND status = 'pending';

-- name: RetireManifest :execrows
-- Retires an approved manifest.
UPDATE whitetower.module_manifests
SET status = 'retired', retired_by = sqlc.arg(by)::uuid, retired_at = sqlc.arg(at)::timestamptz
WHERE id = sqlc.arg(id) AND status = 'approved';

-- name: RetireModuleManifests :many
-- Retires every approved manifest of the module, as its revocation does,
-- and returns their hashes.
UPDATE whitetower.module_manifests
SET status = 'retired', retired_by = sqlc.arg(by)::uuid, retired_at = sqlc.arg(at)::timestamptz
WHERE module_id = sqlc.arg(module_id) AND status = 'approved'
RETURNING sha256;

-- name: DeclineModuleManifests :many
-- Declines every pending manifest of the module, as its revocation does,
-- and returns their hashes.
UPDATE whitetower.module_manifests
SET status = 'declined', decided_by = sqlc.arg(by)::uuid, decided_at = sqlc.arg(at)::timestamptz
WHERE module_id = sqlc.arg(module_id) AND status = 'pending'
RETURNING sha256;

-- name: GetManifest :one
-- A manifest of the module, with its canonical JSON, and who uploaded,
-- decided and retired it.
SELECT mm.id, mm.module_id, mm.sha256, mm.canonical, mm.module_version, mm.display_name, mm.vendor,
  mm.capabilities, mm.contract_versions, mm.emits, mm.status,
  mm.uploaded_at, mm.uploaded_by, up.kind AS uploaded_by_kind, up.display_name AS uploaded_by_name,
  mm.decided_at, mm.decided_by, dp.kind AS decided_by_kind, dp.display_name AS decided_by_name,
  mm.retired_at, mm.retired_by, tp.kind AS retired_by_kind, tp.display_name AS retired_by_name
FROM whitetower.module_manifests mm
JOIN whitetower.principals up ON up.id = mm.uploaded_by
LEFT JOIN whitetower.principals dp ON dp.id = mm.decided_by
LEFT JOIN whitetower.principals tp ON tp.id = mm.retired_by
WHERE mm.id = sqlc.arg(id) AND mm.module_id = sqlc.arg(module_id);

-- name: ListManifests :many
-- A page of the module's manifests, the latest upload first, before the one
-- given, without their canonical JSON.
SELECT mm.id, mm.module_id, mm.sha256, mm.module_version, mm.display_name, mm.vendor,
  mm.capabilities, mm.contract_versions, mm.emits, mm.status,
  mm.uploaded_at, mm.uploaded_by, up.kind AS uploaded_by_kind, up.display_name AS uploaded_by_name,
  mm.decided_at, mm.decided_by, dp.kind AS decided_by_kind, dp.display_name AS decided_by_name,
  mm.retired_at, mm.retired_by, tp.kind AS retired_by_kind, tp.display_name AS retired_by_name
FROM whitetower.module_manifests mm
JOIN whitetower.principals up ON up.id = mm.uploaded_by
LEFT JOIN whitetower.principals dp ON dp.id = mm.decided_by
LEFT JOIN whitetower.principals tp ON tp.id = mm.retired_by
WHERE mm.module_id = sqlc.arg(module_id)
  AND (sqlc.narg(before)::uuid IS NULL OR mm.id < sqlc.narg(before)::uuid)
ORDER BY mm.id DESC
LIMIT sqlc.arg(page_limit);
