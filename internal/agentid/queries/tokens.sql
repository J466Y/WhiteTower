-- The token endpoint (plan P1-05, steps 4 to 6) ------------------------------------

-- name: AssertionCredential :one
-- The credential that signed a client assertion, by its holder, the client
-- ID, and its thumbprint, the assertion's kid, which the index
-- machine_credentials_key_id serves. Read without a lock, before the
-- issuance transaction: the gate reads its status again.
SELECT id, agent_id, module_id, thumbprint, algorithm, public_jwk, last_used_at
FROM whitetower.machine_credentials
WHERE coalesce(agent_id, module_id) = sqlc.arg(holder_id)::uuid AND key_id = sqlc.arg(thumbprint);

-- name: UseAssertion :execrows
-- Uses up a client assertion's jti until its expiry. It inserts nothing for
-- a jti that the client used before.
INSERT INTO whitetower.used_assertions (client_id, jti, expires_at)
VALUES (sqlc.arg(client_id), sqlc.arg(jti), sqlc.arg(expires_at))
ON CONFLICT (client_id, jti) DO NOTHING;

-- name: MarkReplayed :execrows
-- Records when a used assertion was first presented again, at the time given
-- from the application's clock; it changes nothing once recorded.
UPDATE whitetower.used_assertions SET replayed_at = sqlc.arg(replayed_at)
WHERE client_id = sqlc.arg(client_id) AND jti = sqlc.arg(jti) AND replayed_at IS NULL;

-- name: GateState :one
-- What the governance gate decides on, in one snapshot: the credential, its
-- agent's lifecycle state, governance state and attributes, or its module's
-- status, the fleet's run state, and the governance head's committed
-- version. It is a plain read, with no locking clause: at read committed it
-- waits for no lock that a halt holds, and sees every halt committed before
-- it.
SELECT c.status, c.environment, c.expires_at,
  a.lifecycle_state, a.suspended_from,
  g.run_state, g.attributes,
  m.status AS module_status,
  f.run_state AS fleet_run_state,
  h.version AS state_version
FROM whitetower.machine_credentials c
LEFT JOIN whitetower.agents a ON a.id = c.agent_id
LEFT JOIN whitetower.governance_state g ON g.agent_id = c.agent_id
LEFT JOIN whitetower.modules m ON m.id = c.module_id
CROSS JOIN whitetower.fleet_state f
CROSS JOIN whitetower.governance_head h
WHERE c.id = sqlc.arg(id);

-- name: TouchCredential :exec
-- Records that an active credential was used, at the time given from the
-- application's clock, unless it was recorded after the time given, or a
-- writer holds the credential's row: it never waits for one.
UPDATE whitetower.machine_credentials c SET last_used_at = sqlc.arg(used_at)
WHERE c.id = (
  SELECT u.id FROM whitetower.machine_credentials u
  WHERE u.id = sqlc.arg(id) AND u.status = 'active'
    AND (u.last_used_at IS NULL OR u.last_used_at < sqlc.arg(used_before))
  FOR UPDATE SKIP LOCKED);

-- name: DeleteExpiredAssertions :execrows
-- Deletes at most batch_size used assertions that expired before the time
-- given, which the index used_assertions_by_expiry serves.
DELETE FROM whitetower.used_assertions d
WHERE (d.client_id, d.jti) IN (
  SELECT e.client_id, e.jti FROM whitetower.used_assertions e
  WHERE e.expires_at < sqlc.arg(expired_before)
  LIMIT sqlc.arg(batch_size));

-- name: RevokedCredentials :many
-- The thumbprints of the credentials revoked after the time given, from the
-- application's clock, which the index machine_credentials_revoked serves.
SELECT thumbprint FROM whitetower.machine_credentials WHERE revoked_at > sqlc.arg(revoked_after);
