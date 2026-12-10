-- Machine credentials (plan P1-05, step 3) -----------------------------------------

-- name: AgentLifecycle :one
-- The lifecycle state of an agent, read without a lock: whether the caller
-- may see it, and whether it takes a new credential.
SELECT lifecycle_state FROM whitetower.agents WHERE id = $1;

-- name: ModuleStatus :one
-- The status of a module and how its instances authenticate, read without
-- a lock: only an approved module whose instances authenticate as the
-- module takes a credential.
SELECT status, identity FROM whitetower.modules WHERE id = $1;

-- name: LockHolderCredentials :exec
-- Takes the transaction-level advisory lock that serializes, for one agent
-- or module, the writers of its credentials and the retirement of the agent
-- (T14). Its key is in the two-key form: a class of agentid's, and a hash of
-- the holder's ID.
SELECT pg_advisory_xact_lock(sqlc.arg(class)::int, sqlc.arg(key)::int);

-- name: CountActiveCredentials :one
-- How many credentials of the holder are active, expired or not, which the
-- index machine_credentials_key_id serves.
SELECT count(*) FROM whitetower.machine_credentials
WHERE coalesce(agent_id, module_id) = sqlc.arg(holder_id)::uuid AND status = 'active';

-- name: InsertCredential :exec
-- Registers a credential, named by its key's thumbprint, at the time given
-- from the application's clock.
INSERT INTO whitetower.machine_credentials (id, agent_id, module_id, key_id, public_jwk, algorithm, thumbprint,
  environment, created_by, created_at, expires_at)
VALUES (sqlc.arg(id), sqlc.narg(agent_id), sqlc.narg(module_id), sqlc.arg(thumbprint), sqlc.arg(public_jwk),
  sqlc.arg(algorithm), sqlc.arg(thumbprint), sqlc.arg(environment), sqlc.arg(created_by), sqlc.arg(created_at),
  sqlc.narg(expires_at));

-- name: GetCredential :one
-- A credential of the holder, by its thumbprint, with who registered it and
-- who revoked it.
SELECT c.id, c.agent_id, c.module_id, c.thumbprint, c.algorithm, c.public_jwk, c.environment, c.status,
  c.created_at, c.created_by, cp.kind AS created_by_kind, cp.display_name AS created_by_name,
  c.expires_at, c.revoked_at, c.revoked_by, rp.kind AS revoked_by_kind, rp.display_name AS revoked_by_name,
  c.revocation_reason, c.last_used_at
FROM whitetower.machine_credentials c
JOIN whitetower.principals cp ON cp.id = c.created_by
LEFT JOIN whitetower.principals rp ON rp.id = c.revoked_by
WHERE coalesce(c.agent_id, c.module_id) = sqlc.arg(holder_id)::uuid AND c.key_id = sqlc.arg(thumbprint);

-- name: ListAgentCredentials :many
-- A page of the agent's credentials, newest first, before the one given.
SELECT c.id, c.agent_id, c.module_id, c.thumbprint, c.algorithm, c.public_jwk, c.environment, c.status,
  c.created_at, c.created_by, cp.kind AS created_by_kind, cp.display_name AS created_by_name,
  c.expires_at, c.revoked_at, c.revoked_by, rp.kind AS revoked_by_kind, rp.display_name AS revoked_by_name,
  c.revocation_reason, c.last_used_at
FROM whitetower.machine_credentials c
JOIN whitetower.principals cp ON cp.id = c.created_by
LEFT JOIN whitetower.principals rp ON rp.id = c.revoked_by
WHERE coalesce(c.agent_id, c.module_id) = sqlc.arg(agent_id)::uuid AND c.agent_id IS NOT NULL
  AND (sqlc.narg(before)::uuid IS NULL OR c.id < sqlc.narg(before)::uuid)
ORDER BY c.id DESC
LIMIT sqlc.arg(page_limit);

-- name: ListModuleCredentials :many
-- A page of the module's credentials, newest first, before the one given.
SELECT c.id, c.agent_id, c.module_id, c.thumbprint, c.algorithm, c.public_jwk, c.environment, c.status,
  c.created_at, c.created_by, cp.kind AS created_by_kind, cp.display_name AS created_by_name,
  c.expires_at, c.revoked_at, c.revoked_by, rp.kind AS revoked_by_kind, rp.display_name AS revoked_by_name,
  c.revocation_reason, c.last_used_at
FROM whitetower.machine_credentials c
JOIN whitetower.principals cp ON cp.id = c.created_by
LEFT JOIN whitetower.principals rp ON rp.id = c.revoked_by
WHERE coalesce(c.agent_id, c.module_id) = sqlc.arg(module_id)::uuid AND c.module_id IS NOT NULL
  AND (sqlc.narg(before)::uuid IS NULL OR c.id < sqlc.narg(before)::uuid)
ORDER BY c.id DESC
LIMIT sqlc.arg(page_limit);

-- name: RevokeCredential :execrows
-- Revokes an active credential, for the reason given, by the principal
-- given, at the time given from the application's clock.
UPDATE whitetower.machine_credentials
SET status = 'revoked', revoked_at = sqlc.arg(revoked_at)::timestamptz, revoked_by = sqlc.arg(revoked_by)::uuid,
  revocation_reason = sqlc.arg(reason)::text
WHERE id = sqlc.arg(id) AND status = 'active';

-- name: RevokeAgentCredentials :many
-- Revokes every active credential of the agent, as its retirement does
-- (T14), and returns their thumbprints.
UPDATE whitetower.machine_credentials
SET status = 'revoked', revoked_at = sqlc.arg(revoked_at)::timestamptz, revoked_by = sqlc.arg(revoked_by)::uuid,
  revocation_reason = 'agent_retired'
WHERE coalesce(agent_id, module_id) = sqlc.arg(agent_id)::uuid AND agent_id IS NOT NULL AND status = 'active'
RETURNING thumbprint;

-- name: RevokeModuleCredentials :many
-- Revokes every active credential of the module, as its revocation does
-- (MAN-4), and returns their thumbprints.
UPDATE whitetower.machine_credentials
SET status = 'revoked', revoked_at = sqlc.arg(revoked_at)::timestamptz, revoked_by = sqlc.arg(revoked_by)::uuid,
  revocation_reason = 'module_revoked'
WHERE coalesce(agent_id, module_id) = sqlc.arg(module_id)::uuid AND module_id IS NOT NULL AND status = 'active'
RETURNING thumbprint;
