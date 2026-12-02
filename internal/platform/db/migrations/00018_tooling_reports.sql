-- +goose Up
-- Observations and definitions from tooling reports (plan P1-16, pull request
-- 3; RFC-0002, sections 3, 4 and 9; domain model, sections 3.9 and 5).
--
-- Reports never authorize anything (CORE-10). The core redacts what they
-- bring again, with the deployment's redaction rules, before it stores it
-- (CORE-11), and applies the rules again to what the catalog holds whenever
-- they change. An entry whose reference changes keeps its status; entries
-- that become one are merged into a discovered entry, enabled for no agent,
-- so that a merge never approves or enables anything (the reviewer's decision
-- 8 of 2026-12-02).

-- The deployment's redaction rules (EP-14; domain model, section 5): none by
-- default. Reports and the job that applies them again read them at use.
INSERT INTO whitetower.settings (key, value) VALUES
  ('catalog.redaction_rules', '{"url_prefixes": [], "flags": []}');

-- Merged entries ---------------------------------------------------------------

-- A merged entry stays as history, its key reserved, and names the entry it
-- became. Its foreign key is checked at commit: a merge into a new entry marks
-- the members merged before the new entry takes their reference, which only
-- one entry that is not merged may hold.
ALTER TABLE whitetower.catalog_servers
  ADD COLUMN merged_into uuid REFERENCES whitetower.catalog_servers (id) DEFERRABLE INITIALLY DEFERRED,
  ADD COLUMN merged_at   timestamptz,
  ADD CONSTRAINT catalog_servers_merged CHECK ((merged_into IS NULL) = (merged_at IS NULL) AND merged_into <> id);
ALTER TABLE whitetower.catalog_tools
  ADD COLUMN merged_into uuid REFERENCES whitetower.catalog_tools (id) DEFERRABLE INITIALLY DEFERRED,
  ADD COLUMN merged_at   timestamptz,
  ADD CONSTRAINT catalog_tools_merged CHECK ((merged_into IS NULL) = (merged_at IS NULL) AND merged_into <> id);
ALTER TABLE whitetower.catalog_models
  ADD COLUMN merged_into uuid REFERENCES whitetower.catalog_models (id) DEFERRABLE INITIALLY DEFERRED,
  ADD COLUMN merged_at   timestamptz,
  ADD CONSTRAINT catalog_models_merged CHECK ((merged_into IS NULL) = (merged_at IS NULL) AND merged_into <> id);

-- A reference is unique among the entries that are not merged, since merged
-- entries share the reference of the entry they became. A partial unique
-- index, unlike a unique constraint, cannot back a foreign key, so PostgreSQL
-- no longer counts the reference columns as key columns: rewriting a
-- reference takes FOR NO KEY UPDATE rather than FOR UPDATE, and never blocks
-- the key-share locks that the foreign keys of inserted rows take, such as
-- those that a writer inserts while it holds the governance version counter
-- (the design of the halt path, section 2).
ALTER TABLE whitetower.catalog_servers DROP CONSTRAINT catalog_servers_reference_key;
CREATE UNIQUE INDEX catalog_servers_reference ON whitetower.catalog_servers (reference) WHERE merged_into IS NULL;
ALTER TABLE whitetower.catalog_models DROP CONSTRAINT catalog_models_provider_endpoint_name_key;
CREATE UNIQUE INDEX catalog_models_reference ON whitetower.catalog_models (provider, endpoint, name)
  WHERE merged_into IS NULL;

-- An entry is added unmerged, and a merged entry stays merged: it is never
-- approved, declined or merged again.
-- +goose StatementBegin
CREATE FUNCTION whitetower.keep_catalog_merge() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.merged_into IS NOT NULL THEN
      RAISE EXCEPTION 'whitetower: an entry of %.% is added unmerged', TG_TABLE_SCHEMA, TG_TABLE_NAME
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.merged_into IS NOT NULL
     AND (NEW.merged_into, NEW.merged_at, NEW.status, NEW.approved_by, NEW.approved_at, NEW.declined_by, NEW.declined_at)
         IS DISTINCT FROM (OLD.merged_into, OLD.merged_at, OLD.status, OLD.approved_by, OLD.approved_at, OLD.declined_by, OLD.declined_at) THEN
    RAISE EXCEPTION 'whitetower: merged entry % of %.% stays merged, and is never approved or declined', OLD.id, TG_TABLE_SCHEMA, TG_TABLE_NAME
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER catalog_servers_keep_merge BEFORE INSERT OR UPDATE ON whitetower.catalog_servers
  FOR EACH ROW EXECUTE FUNCTION whitetower.keep_catalog_merge();
CREATE TRIGGER catalog_tools_keep_merge BEFORE INSERT OR UPDATE ON whitetower.catalog_tools
  FOR EACH ROW EXECUTE FUNCTION whitetower.keep_catalog_merge();
CREATE TRIGGER catalog_models_keep_merge BEFORE INSERT OR UPDATE ON whitetower.catalog_models
  FOR EACH ROW EXECUTE FUNCTION whitetower.keep_catalog_merge();

-- An entry is merged only into a discovered entry that is not merged, checked
-- at commit, once the entry it becomes exists: so a merge never approves
-- anything, and enables nothing, since only approved entries are enabled.
-- The tools of a merged server merge after it, in batches, into the tools of
-- their names of the server it became, which a reviewer may have approved
-- meanwhile: a tool merges into a tool that is not merged, approved or not,
-- which approves nothing, since what is merged stays history.
-- +goose StatementBegin
CREATE FUNCTION whitetower.merge_into_discovered() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  allowed boolean;
BEGIN
  EXECUTE format('SELECT EXISTS (SELECT FROM %I.%I WHERE id = $1 AND merged_into IS NULL AND (status = ''discovered'' OR $2))',
                 TG_TABLE_SCHEMA, TG_TABLE_NAME)
    USING NEW.merged_into, TG_TABLE_NAME = 'catalog_tools' INTO allowed;
  IF NOT allowed THEN
    RAISE EXCEPTION 'whitetower: entry % of %.% is merged only into a discovered entry that is not merged', NEW.id, TG_TABLE_SCHEMA, TG_TABLE_NAME
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE CONSTRAINT TRIGGER catalog_servers_merge_into_discovered
  AFTER UPDATE OF merged_into ON whitetower.catalog_servers DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW WHEN (OLD.merged_into IS NULL AND NEW.merged_into IS NOT NULL)
  EXECUTE FUNCTION whitetower.merge_into_discovered();
CREATE CONSTRAINT TRIGGER catalog_tools_merge_into_discovered
  AFTER UPDATE OF merged_into ON whitetower.catalog_tools DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW WHEN (OLD.merged_into IS NULL AND NEW.merged_into IS NOT NULL)
  EXECUTE FUNCTION whitetower.merge_into_discovered();
CREATE CONSTRAINT TRIGGER catalog_models_merge_into_discovered
  AFTER UPDATE OF merged_into ON whitetower.catalog_models DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW WHEN (OLD.merged_into IS NULL AND NEW.merged_into IS NOT NULL)
  EXECUTE FUNCTION whitetower.merge_into_discovered();

-- Nothing merged is enabled: neither a merged tool or model, nor a tool of a
-- merged server, whose tools the job merges after it (plan P1-16, step 4).
-- +goose StatementBegin
CREATE FUNCTION whitetower.enable_nothing_merged() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM whitetower.catalog_tools t
             LEFT JOIN whitetower.catalog_servers s ON s.id = t.server_id
             WHERE t.id = NEW.tool_id AND (t.merged_into IS NOT NULL OR s.merged_into IS NOT NULL))
     OR EXISTS (SELECT FROM whitetower.catalog_models m WHERE m.id = NEW.model_id AND m.merged_into IS NOT NULL) THEN
    RAISE EXCEPTION 'whitetower: a merged entry of the catalog is never enabled'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER agent_tooling_nothing_merged BEFORE INSERT ON whitetower.agent_tooling
  FOR EACH ROW EXECUTE FUNCTION whitetower.enable_nothing_merged();

-- Observations -------------------------------------------------------------------

-- The definitions that each instance's current reports name, which
-- ReportDefinitions stores and refuses the others of (RFC-0002, section 4.1).
CREATE INDEX tooling_observations_reported_definitions ON whitetower.tooling_observations (instance_id, definition_sha256)
  WHERE ended_at IS NULL AND definition_sha256 IS NOT NULL;

-- The job that applies the redaction rules again -----------------------------------

-- read_up_to is the version of catalog.redaction_rules that the job last
-- applied to the whole catalog. It starts below the setting's first version,
-- so that the job's first run applies EP-14's own redaction, the
-- normalization of URLs and the display forms derived from references to what
-- declarations brought before this migration.
INSERT INTO whitetower.job_state (name, read_up_to) VALUES ('catalog-redaction', 0);
