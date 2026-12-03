-- +goose Up
-- Machine credentials (plan P1-05, pull request 1; AID-02, AID-05, AID-06):
-- the public keys that agents and module instances sign their token
-- requests with. The core writes them from this part on, and the database
-- keeps the rules that the token endpoint will rely on, so that a row
-- written past the core, or a later change of the core that forgot a rule,
-- fails.

-- A key is named by its RFC 7638 JWK thumbprint (SHA-256, base64url without
-- padding), which is also the kid of the assertions it signs (contracts,
-- section 4.2). It holds a public key of the two kinds the core accepts, and
-- nothing that a private or a symmetric key holds, so that no key confusion
-- reaches the token endpoint (threat model, T-21).
ALTER TABLE whitetower.machine_credentials
  ADD CONSTRAINT machine_credentials_key_id_is_thumbprint CHECK (key_id = thumbprint),
  ADD CONSTRAINT machine_credentials_thumbprint_form CHECK (thumbprint ~ '^[A-Za-z0-9_-]{43}$'),
  ADD CONSTRAINT machine_credentials_public_only
    CHECK (NOT public_jwk ?| ARRAY['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k']),
  ADD CONSTRAINT machine_credentials_key_type CHECK (
       (algorithm = 'ES256' AND public_jwk ->> 'kty' = 'EC' AND public_jwk ->> 'crv' = 'P-256')
    OR (algorithm = 'EdDSA' AND public_jwk ->> 'kty' = 'OKP' AND public_jwk ->> 'crv' = 'Ed25519'));

-- Every credential carries an environment, a module's too: an enforcement
-- point that authenticates as its module takes its credential's environment
-- (the design of the halt path, decision 7), and requiring it of every
-- module keeps it whatever capabilities a later manifest declares (plan
-- P1-05, decision 8). It replaces the check that required it of agents only.
ALTER TABLE whitetower.machine_credentials ALTER COLUMN environment SET NOT NULL;
ALTER TABLE whitetower.machine_credentials DROP CONSTRAINT machine_credentials_agent_environment;

-- Why a credential was revoked: by a person (revoked), by a rotation that
-- replaced it (rotated), or by the retirement of its agent (agent_retired).
-- No free text: the reason is one of these, recorded with the revocation.
ALTER TABLE whitetower.machine_credentials
  ADD CONSTRAINT machine_credentials_revocation_reason
    CHECK (revocation_reason IN ('revoked', 'rotated', 'agent_retired')),
  ADD CONSTRAINT machine_credentials_revocation_explained
    CHECK ((status = 'revoked') = (revocation_reason IS NOT NULL));

-- A credential keeps its key, its holder, its environment, its expiry and
-- who registered it; only its revocation and the time of its last use
-- change. A revocation is final: a revoked credential never becomes active
-- again, and its revocation is never rewritten. A credential is never
-- deleted (the runtime role has no grant to), so that the audit log's
-- thumbprints always name a row.
-- +goose StatementBegin
CREATE FUNCTION whitetower.reject_credential_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.id, NEW.agent_id, NEW.module_id, NEW.key_id, NEW.public_jwk, NEW.algorithm, NEW.thumbprint,
      NEW.environment, NEW.created_by, NEW.created_at, NEW.expires_at)
     IS DISTINCT FROM
     (OLD.id, OLD.agent_id, OLD.module_id, OLD.key_id, OLD.public_jwk, OLD.algorithm, OLD.thumbprint,
      OLD.environment, OLD.created_by, OLD.created_at, OLD.expires_at) THEN
    RAISE EXCEPTION 'whitetower: a machine credential keeps its key, its holder, its environment and its expiry'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF OLD.status = 'revoked'
     AND (NEW.status, NEW.revoked_at, NEW.revoked_by, NEW.revocation_reason)
         IS DISTINCT FROM (OLD.status, OLD.revoked_at, OLD.revoked_by, OLD.revocation_reason) THEN
    RAISE EXCEPTION 'whitetower: a machine credential''s revocation is final'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER machine_credentials_immutable BEFORE UPDATE ON whitetower.machine_credentials
  FOR EACH ROW EXECUTE FUNCTION whitetower.reject_credential_change();
CREATE TRIGGER machine_credentials_never_deleted BEFORE DELETE ON whitetower.machine_credentials
  FOR EACH ROW EXECUTE FUNCTION whitetower.reject_change();
