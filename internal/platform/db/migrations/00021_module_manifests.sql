-- +goose Up
-- Module registration (plan P1-07.1, pull request 3; MAN-1, MAN-3, MAN-4,
-- MAN-6): a module is registered with its first manifest, and keeps every
-- manifest it was given, each approved, declined or retired on its own. The
-- core writes modules from this part on, and the database keeps the rules
-- that the module API relies on, so that a row written past the core, or a
-- later change of the core that forgot a rule, fails.

-- No part before this one wrote a module, so the columns that a module's
-- manifests now hold are dropped rather than moved.
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM whitetower.modules) THEN
    RAISE EXCEPTION 'whitetower: modules exist that no core wrote';
  END IF;
END
$$;
-- +goose StatementEnd

-- What every manifest of a module declares alike (MAN-3): its name, which is
-- the slug, how its instances authenticate, and which agents they serve.
-- Only an enforcement point runs inside an agent's process, and it serves
-- that agent only. What a manifest may change, its version, vendor,
-- capabilities and events among them, is in module_manifests.
ALTER TABLE whitetower.modules
  ADD COLUMN identity text NOT NULL CHECK (identity IN ('agent', 'module')),
  ADD COLUMN agents text NOT NULL CHECK (agents IN ('self', 'bound', 'all')),
  ADD CONSTRAINT modules_agents_of_identity CHECK ((identity = 'agent') = (agents = 'self')),
  DROP COLUMN name,
  DROP COLUMN vendor,
  DROP COLUMN module_version,
  DROP COLUMN manifest,
  DROP COLUMN manifest_sha256,
  DROP COLUMN capabilities,
  DROP COLUMN contract_versions,
  ADD CONSTRAINT modules_approval_of_status
    CHECK ((status <> 'approved' OR approved_at IS NOT NULL) AND (status <> 'pending' OR approved_at IS NULL)),
  ADD CONSTRAINT modules_revoker_recorded CHECK ((revoked_at IS NULL) = (revoked_by IS NULL));

-- Times come from the core's clock, never from the database's.
ALTER TABLE whitetower.modules ALTER COLUMN registered_at DROP DEFAULT;
ALTER TABLE whitetower.modules ALTER COLUMN updated_at DROP DEFAULT;

-- A module starts pending, keeps its name, identity, agents and
-- registration, is approved at most once, with the approval of its first
-- manifest, and its revocation is final. A module is never deleted, so that
-- the audit log's IDs always name a row.
-- +goose StatementBegin
CREATE FUNCTION whitetower.reject_module_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'pending' THEN
      RAISE EXCEPTION 'whitetower: a module starts pending'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
  END IF;
  IF (NEW.id, NEW.slug, NEW.identity, NEW.agents, NEW.registered_by, NEW.registered_at)
     IS DISTINCT FROM
     (OLD.id, OLD.slug, OLD.identity, OLD.agents, OLD.registered_by, OLD.registered_at) THEN
    RAISE EXCEPTION 'whitetower: a module keeps its name, its identity, its agents and its registration'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NEW.status IS DISTINCT FROM OLD.status
     AND (OLD.status, NEW.status) NOT IN (('pending', 'approved'), ('pending', 'revoked'), ('approved', 'revoked')) THEN
    RAISE EXCEPTION 'whitetower: a module is approved once, and its revocation is final'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF (NEW.approved_by, NEW.approved_at) IS DISTINCT FROM (OLD.approved_by, OLD.approved_at)
     AND NOT (OLD.status = 'pending' AND NEW.status = 'approved') THEN
    RAISE EXCEPTION 'whitetower: a module''s approval is recorded when it is approved, and kept'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF (NEW.revoked_by, NEW.revoked_at) IS DISTINCT FROM (OLD.revoked_by, OLD.revoked_at)
     AND NOT (OLD.status <> 'revoked' AND NEW.status = 'revoked') THEN
    RAISE EXCEPTION 'whitetower: a module''s revocation is recorded when it is revoked, and kept'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER modules_lifecycle BEFORE INSERT OR UPDATE ON whitetower.modules
  FOR EACH ROW EXECUTE FUNCTION whitetower.reject_module_change();
CREATE TRIGGER modules_never_deleted BEFORE DELETE ON whitetower.modules
  FOR EACH ROW EXECUTE FUNCTION whitetower.reject_change();

-- A module's manifests (MAN-1, MAN-3), each named by the SHA-256 of its RFC
-- 8785 canonical JSON, which is kept as it was hashed, at most 64 KiB, so
-- that the hash can always be checked against it. The columns beside it are
-- what the core reads of it without parsing it again. A hash comes once per
-- module: a manifest that was declined or retired is never uploaded again,
-- and a change takes a new manifest.
CREATE TABLE whitetower.module_manifests (
  id                uuid PRIMARY KEY,
  module_id         uuid NOT NULL REFERENCES whitetower.modules (id),
  sha256            bytea NOT NULL CHECK (octet_length(sha256) = 32),
  canonical         bytea NOT NULL CHECK (octet_length(canonical) BETWEEN 2 AND 65536),
  module_version    text NOT NULL CHECK (length(module_version) BETWEEN 1 AND 64),
  display_name      text CHECK (length(display_name) BETWEEN 1 AND 200),
  vendor            text NOT NULL CHECK (length(vendor) BETWEEN 1 AND 200),
  capabilities      text[] NOT NULL CHECK (cardinality(capabilities) >= 1
    AND capabilities <@ ARRAY['enforcement-point', 'policy-engine', 'runtime-control', 'event-source']),
  contract_versions text[] NOT NULL CHECK (cardinality(contract_versions) >= 1),
  emits             text[] NOT NULL,
  status            text NOT NULL CHECK (status IN ('pending', 'approved', 'declined', 'retired')),
  uploaded_by       uuid NOT NULL REFERENCES whitetower.principals (id),
  uploaded_at       timestamptz NOT NULL,
  decided_by        uuid REFERENCES whitetower.principals (id),
  decided_at        timestamptz,
  retired_by        uuid REFERENCES whitetower.principals (id),
  retired_at        timestamptz,
  UNIQUE (module_id, sha256),
  CONSTRAINT module_manifests_hash CHECK (sha256 = sha256(canonical)),
  CONSTRAINT module_manifests_decision_recorded
    CHECK ((status = 'pending') = (decided_at IS NULL) AND (decided_at IS NULL) = (decided_by IS NULL)),
  CONSTRAINT module_manifests_retirement_recorded
    CHECK ((status = 'retired') = (retired_at IS NOT NULL) AND (retired_at IS NULL) = (retired_by IS NULL))
);
CREATE INDEX module_manifests_by_module ON whitetower.module_manifests (module_id, id);

-- A manifest starts pending and keeps its content. It is approved or
-- declined once, and an approved manifest is retired once. A revoked module
-- takes no new manifest and approves none. A manifest is never deleted.
-- +goose StatementBegin
CREATE FUNCTION whitetower.reject_module_manifest_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'pending' THEN
      RAISE EXCEPTION 'whitetower: a module manifest starts pending'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
  ELSE
    IF (NEW.id, NEW.module_id, NEW.sha256, NEW.canonical, NEW.module_version, NEW.display_name, NEW.vendor,
        NEW.capabilities, NEW.contract_versions, NEW.emits, NEW.uploaded_by, NEW.uploaded_at)
       IS DISTINCT FROM
       (OLD.id, OLD.module_id, OLD.sha256, OLD.canonical, OLD.module_version, OLD.display_name, OLD.vendor,
        OLD.capabilities, OLD.contract_versions, OLD.emits, OLD.uploaded_by, OLD.uploaded_at) THEN
      RAISE EXCEPTION 'whitetower: a module manifest keeps its content'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status
       AND (OLD.status, NEW.status) NOT IN (('pending', 'approved'), ('pending', 'declined'), ('approved', 'retired')) THEN
      RAISE EXCEPTION 'whitetower: a module manifest is decided once, and retired once after its approval'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.decided_by, NEW.decided_at) IS DISTINCT FROM (OLD.decided_by, OLD.decided_at)
       AND NOT (OLD.status = 'pending' AND NEW.status <> 'pending') THEN
      RAISE EXCEPTION 'whitetower: a module manifest''s decision is recorded when it is decided, and kept'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.retired_by, NEW.retired_at) IS DISTINCT FROM (OLD.retired_by, OLD.retired_at)
       AND NOT (OLD.status = 'approved' AND NEW.status = 'retired') THEN
      RAISE EXCEPTION 'whitetower: a module manifest''s retirement is recorded when it is retired, and kept'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
  END IF;
  IF NEW.status IN ('pending', 'approved') AND (TG_OP = 'INSERT' OR NEW.status IS DISTINCT FROM OLD.status)
     AND EXISTS (SELECT 1 FROM whitetower.modules WHERE id = NEW.module_id AND status = 'revoked') THEN
    RAISE EXCEPTION 'whitetower: a revoked module takes no manifest and approves none'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER module_manifests_lifecycle BEFORE INSERT OR UPDATE ON whitetower.module_manifests
  FOR EACH ROW EXECUTE FUNCTION whitetower.reject_module_manifest_change();
CREATE TRIGGER module_manifests_never_deleted BEFORE DELETE ON whitetower.module_manifests
  FOR EACH ROW EXECUTE FUNCTION whitetower.reject_change();

GRANT SELECT, INSERT, UPDATE ON whitetower.module_manifests TO whitetower_runtime;

-- A module's revocation revokes its credentials, in its transaction (MAN-4),
-- with a reason of its own, which only a module's credential takes. It
-- replaces the check of the reasons that 00019 added.
ALTER TABLE whitetower.machine_credentials
  DROP CONSTRAINT machine_credentials_revocation_reason,
  ADD CONSTRAINT machine_credentials_revocation_reason
    CHECK (revocation_reason IN ('revoked', 'rotated', 'agent_retired', 'module_revoked')),
  ADD CONSTRAINT machine_credentials_module_revocation
    CHECK (revocation_reason IS DISTINCT FROM 'module_revoked' OR module_id IS NOT NULL);
