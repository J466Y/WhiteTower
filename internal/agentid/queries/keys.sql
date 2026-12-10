-- The keys that sign access tokens (plan P1-05, step 1) -----------------------------

-- name: LockTokenKeys :exec
-- Takes the transaction-level advisory lock that serializes the changes of
-- the token keys: the rotation job's and the withdrawal's, and no other
-- writer's. Its key is in the two-key form: a class of agentid's, and 0.
SELECT pg_advisory_xact_lock(sqlc.arg(class)::int, 0);

-- name: PublishedTokenKeys :many
-- What a replica's JWKS may publish, of the keys whose private halves it
-- holds: the next ones, the active one, and those retired after the time
-- given; and the active key whether it holds it or not. A withdrawn key is
-- never among them.
SELECT key_id, status, created_at
FROM whitetower.signing_keys
WHERE purpose = 'token'
  AND (status = 'active'
    OR (key_id = ANY(sqlc.arg(key_ids)::text[])
      AND (status = 'next' OR (status = 'retired' AND retired_at > sqlc.arg(retired_after)))))
ORDER BY created_at, key_id;

-- name: TokenKeysToRotate :many
-- The token keys that the rotation job may change, next and active, and the
-- rows of any purpose and status that hold a key given, which it never
-- publishes again.
SELECT key_id, purpose, status, created_at, activated_at, retired_at
FROM whitetower.signing_keys
WHERE (purpose = 'token' AND status IN ('next', 'active')) OR key_id = ANY(sqlc.arg(key_ids)::text[])
ORDER BY created_at, key_id;

-- name: GetSigningKey :one
-- A signing key of any purpose, by its ID.
SELECT key_id, purpose, status, created_at, activated_at, retired_at, withdrawn_at, withdrawal_reason
FROM whitetower.signing_keys
WHERE key_id = $1;

-- name: ListTokenKeys :many
-- Every token key, oldest first.
SELECT key_id, status, created_at, activated_at, retired_at, withdrawn_at, withdrawal_reason
FROM whitetower.signing_keys
WHERE purpose = 'token'
ORDER BY created_at, key_id;

-- name: InsertTokenKey :exec
-- Publishes a token key as next, at the time given from the application's
-- clock.
INSERT INTO whitetower.signing_keys (key_id, purpose, algorithm, public_jwk, status, created_at)
VALUES (sqlc.arg(key_id), 'token', 'ES256', sqlc.arg(public_jwk), 'next', sqlc.arg(created_at));

-- name: ActivateTokenKey :execrows
-- Makes a next token key active, at the time given.
UPDATE whitetower.signing_keys SET status = 'active', activated_at = sqlc.arg(activated_at)
WHERE key_id = sqlc.arg(key_id) AND purpose = 'token' AND status = 'next';

-- name: RetireTokenKey :execrows
-- Retires a next or active token key, at the time given.
UPDATE whitetower.signing_keys SET status = 'retired', retired_at = sqlc.arg(retired_at)
WHERE key_id = sqlc.arg(key_id) AND purpose = 'token' AND status IN ('next', 'active');

-- name: WithdrawTokenKey :execrows
-- Withdraws a token key that is not withdrawn yet, at the time given, for
-- good.
UPDATE whitetower.signing_keys
SET status = 'withdrawn', withdrawn_at = sqlc.arg(withdrawn_at), withdrawal_reason = sqlc.arg(reason)
WHERE key_id = sqlc.arg(key_id) AND purpose = 'token' AND status <> 'withdrawn';
