-- +goose Up
-- The token endpoint (plan P1-05, pull request 3; AID-03, AID-04): the
-- replay cache of client assertions, and what lets every replica refuse the
-- live tokens of a revoked credential.

-- A client assertion is used once (T-20): the endpoint inserts its jti, per
-- client, in the issuance transaction, whatever the gate then decides, and a
-- leader job deletes the rows whose assertions have expired. The client ID
-- is an agent's or a module's ID, as a lowercase UUID, and the jti what the
-- endpoint accepts: printable ASCII, at most 255 characters. replayed_at is
-- when the assertion was first presented again, from the application's
-- clock: a replay is audited once per jti. The table was never written
-- before this migration, so the checks hold for every row.
ALTER TABLE whitetower.used_assertions
  ADD COLUMN replayed_at timestamptz,
  ADD CONSTRAINT used_assertions_client_id
    CHECK (client_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
  ADD CONSTRAINT used_assertions_jti CHECK (jti ~ '^[!-~]{1,255}$');

-- Each replica reads, every 10 seconds, the credentials revoked within the
-- longest lifetime of an access token, whose live tokens its verifier
-- refuses.
CREATE INDEX machine_credentials_revoked ON whitetower.machine_credentials (revoked_at)
  WHERE revoked_at IS NOT NULL;
