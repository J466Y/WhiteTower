-- +goose Up
-- The token keys and their rotation (plan P1-05, pull request 2; AID-03,
-- AID-05). A token key's private half is read from files on every replica
-- and never enters the database; signing_keys keeps its public half and its
-- rotation state, which a leader job and the emergency withdrawal change.
-- The checkpoint key's flow stays as plan P1-02 built it: the rules below
-- that would change it hold for token keys only.

-- Every signing key is named by its RFC 7638 JWK thumbprint (SHA-256,
-- base64url without padding), the kid of what it signs, and holds a public
-- key of the two kinds the core signs with, and nothing that a private or a
-- symmetric key holds. These widen the check of 00001, which refused only
-- the member d.
ALTER TABLE whitetower.signing_keys
  ADD CONSTRAINT signing_keys_key_id_is_thumbprint CHECK (key_id ~ '^[A-Za-z0-9_-]{43}$'),
  ADD CONSTRAINT signing_keys_public_only
    CHECK (NOT public_jwk ?| ARRAY['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k']),
  ADD CONSTRAINT signing_keys_key_type CHECK (
       (algorithm = 'ES256' AND public_jwk ->> 'kty' = 'EC' AND public_jwk ->> 'crv' = 'P-256')
    OR (algorithm = 'EdDSA' AND public_jwk ->> 'kty' = 'OKP' AND public_jwk ->> 'crv' = 'Ed25519'));

-- A token key is withdrawn in an emergency (whitetower keys withdraw): it
-- leaves the JWKS of every replica and never signs again. Only token keys
-- are withdrawn, since the checkpoint key's flow makes any key it loads
-- active again. The reason is one of a fixed list, recorded with the time.
ALTER TABLE whitetower.signing_keys DROP CONSTRAINT signing_keys_status_check;
ALTER TABLE whitetower.signing_keys
  ADD COLUMN withdrawn_at timestamptz,
  ADD COLUMN withdrawal_reason text,
  ADD CONSTRAINT signing_keys_status CHECK (status IN ('next', 'active', 'retired', 'withdrawn')),
  ADD CONSTRAINT signing_keys_withdrawn_tokens_only CHECK (status <> 'withdrawn' OR purpose = 'token'),
  ADD CONSTRAINT signing_keys_withdrawal_reason
    CHECK (withdrawal_reason IN ('compromised', 'suspected_compromise', 'published_in_error')),
  ADD CONSTRAINT signing_keys_withdrawal_explained
    CHECK ((status = 'withdrawn') = (withdrawn_at IS NOT NULL)
       AND (status = 'withdrawn') = (withdrawal_reason IS NOT NULL));

-- Token keys sign with ES256 (ADR-0010). Their times come from the core's
-- clock, never from a default, and agree with their status: a next key was
-- never active, an active one was activated and is not retired, a retired
-- one was retired; each time follows the ones before it.
ALTER TABLE whitetower.signing_keys
  ADD CONSTRAINT signing_keys_token_algorithm CHECK (purpose <> 'token' OR algorithm = 'ES256'),
  ADD CONSTRAINT signing_keys_token_status_times CHECK (purpose <> 'token'
    OR (status = 'next' AND activated_at IS NULL AND retired_at IS NULL)
    OR (status = 'active' AND activated_at IS NOT NULL AND retired_at IS NULL)
    OR (status = 'retired' AND retired_at IS NOT NULL)
    OR status = 'withdrawn'),
  ADD CONSTRAINT signing_keys_token_times_ordered CHECK (purpose <> 'token' OR (
        (activated_at >= created_at) IS NOT FALSE
    AND (retired_at >= coalesce(activated_at, created_at)) IS NOT FALSE
    AND (withdrawn_at >= coalesce(retired_at, activated_at, created_at)) IS NOT FALSE));

-- A signing key keeps its key, its purpose and its creation, so that what it
-- signed always names the same key. A token key moves forward only: next to
-- active, retired or withdrawn; active to retired or withdrawn; retired to
-- withdrawn. Its times and its withdrawal, once set, never change, so a
-- withdrawal is final. A signing key is never deleted (the runtime role has
-- no grant to): checkpoints and bundles name it.
-- +goose StatementBegin
CREATE FUNCTION whitetower.reject_signing_key_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.key_id, NEW.purpose, NEW.algorithm, NEW.public_jwk, NEW.created_at)
     IS DISTINCT FROM (OLD.key_id, OLD.purpose, OLD.algorithm, OLD.public_jwk, OLD.created_at) THEN
    RAISE EXCEPTION 'whitetower: a signing key keeps its key, its purpose and its creation'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF OLD.purpose <> 'token' THEN
    RETURN NEW;
  END IF;
  IF NEW.status <> OLD.status AND (OLD.status, NEW.status) NOT IN (
       ('next', 'active'), ('next', 'retired'), ('next', 'withdrawn'),
       ('active', 'retired'), ('active', 'withdrawn'), ('retired', 'withdrawn')) THEN
    RAISE EXCEPTION 'whitetower: a token key moves from % to % only forward', OLD.status, NEW.status
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF (OLD.activated_at IS NOT NULL AND NEW.activated_at IS DISTINCT FROM OLD.activated_at)
     OR (OLD.retired_at IS NOT NULL AND NEW.retired_at IS DISTINCT FROM OLD.retired_at)
     OR (OLD.withdrawn_at IS NOT NULL AND NEW.withdrawn_at IS DISTINCT FROM OLD.withdrawn_at)
     OR (OLD.withdrawal_reason IS NOT NULL AND NEW.withdrawal_reason IS DISTINCT FROM OLD.withdrawal_reason) THEN
    RAISE EXCEPTION 'whitetower: a token key''s times and its withdrawal are final'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER signing_keys_immutable BEFORE UPDATE ON whitetower.signing_keys
  FOR EACH ROW EXECUTE FUNCTION whitetower.reject_signing_key_change();
CREATE TRIGGER signing_keys_never_deleted BEFORE DELETE ON whitetower.signing_keys
  FOR EACH ROW EXECUTE FUNCTION whitetower.reject_change();
