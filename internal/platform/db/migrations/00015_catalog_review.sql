-- +goose Up
-- The review of the catalog (plan P1-16, pull request 1c; RFC-0002, sections
-- 5, 7.1 and 7.5): approving and declining entries, definitions and digests,
-- the classification of tools, and the arguments that policies may see.
--
-- Only the advisory committee approves or declines, and only a person: the
-- catalog refuses anyone else, and these rules refuse the same. An approval
-- pins exactly the definition or the digest the reviewer saw, one that a
-- report brought and, for a definition, one that the core stores. A decline
-- only denies: an entry stays discovered, and what was declined no longer
-- waits for review, so the same definition or digest reported again does not
-- return to the queue. Nothing is ever approved implicitly.

-- Who approved an entry and when, and who declined it last, when and why. An
-- approved entry keeps its last decline as history.
ALTER TABLE whitetower.catalog_servers
  ADD COLUMN approved_by    uuid REFERENCES whitetower.principals (id),
  ADD COLUMN approved_at    timestamptz,
  ADD COLUMN declined_by    uuid REFERENCES whitetower.principals (id),
  ADD COLUMN declined_at    timestamptz,
  ADD COLUMN decline_reason text CHECK (char_length(decline_reason) BETWEEN 1 AND 1000),
  ADD CONSTRAINT catalog_servers_approval
    CHECK ((approved_by IS NULL) = (status = 'discovered') AND (approved_at IS NULL) = (approved_by IS NULL)),
  ADD CONSTRAINT catalog_servers_decline
    CHECK ((declined_by IS NULL) = (declined_at IS NULL) AND (declined_at IS NULL) = (decline_reason IS NULL));

-- A tool also has its classification, set by the reviewer when it is
-- approved, and its decline is that of the tool itself: the declines of its
-- definitions are on their rows.
ALTER TABLE whitetower.catalog_tools
  ADD COLUMN approved_by    uuid REFERENCES whitetower.principals (id),
  ADD COLUMN approved_at    timestamptz,
  ADD COLUMN declined_by    uuid REFERENCES whitetower.principals (id),
  ADD COLUMN declined_at    timestamptz,
  ADD COLUMN decline_reason text CHECK (char_length(decline_reason) BETWEEN 1 AND 1000),
  ADD COLUMN read_only      boolean,
  ADD COLUMN destructive    boolean,
  ADD COLUMN open_world     boolean,
  ADD CONSTRAINT catalog_tools_approval
    CHECK ((approved_by IS NULL) = (status = 'discovered') AND (approved_at IS NULL) = (approved_by IS NULL)),
  ADD CONSTRAINT catalog_tools_classification
    CHECK ((read_only IS NULL) = (status = 'discovered') AND (destructive IS NULL) = (read_only IS NULL)
           AND (open_world IS NULL) = (read_only IS NULL)),
  ADD CONSTRAINT catalog_tools_decline
    CHECK ((declined_by IS NULL) = (declined_at IS NULL) AND (declined_at IS NULL) = (decline_reason IS NULL));

ALTER TABLE whitetower.catalog_models
  ADD COLUMN approved_by    uuid REFERENCES whitetower.principals (id),
  ADD COLUMN approved_at    timestamptz,
  ADD COLUMN declined_by    uuid REFERENCES whitetower.principals (id),
  ADD COLUMN declined_at    timestamptz,
  ADD COLUMN decline_reason text CHECK (char_length(decline_reason) BETWEEN 1 AND 1000),
  ADD CONSTRAINT catalog_models_approval
    CHECK ((approved_by IS NULL) = (status = 'discovered') AND (approved_at IS NULL) = (approved_by IS NULL)),
  ADD CONSTRAINT catalog_models_decline
    CHECK ((declined_by IS NULL) = (declined_at IS NULL) AND (declined_at IS NULL) = (decline_reason IS NULL));

-- A reported definition or digest waits for review until a reviewer approves
-- or declines it: who approved it last and when, and who declined it last,
-- when and why.
ALTER TABLE whitetower.catalog_reported_definitions
  ADD COLUMN approved_by    uuid REFERENCES whitetower.principals (id),
  ADD COLUMN approved_at    timestamptz,
  ADD COLUMN declined_by    uuid REFERENCES whitetower.principals (id),
  ADD COLUMN declined_at    timestamptz,
  ADD COLUMN decline_reason text CHECK (char_length(decline_reason) BETWEEN 1 AND 1000),
  ADD CONSTRAINT catalog_reported_definitions_approval CHECK ((approved_at IS NULL) = (approved_by IS NULL)),
  ADD CONSTRAINT catalog_reported_definitions_decline
    CHECK ((declined_by IS NULL) = (declined_at IS NULL) AND (declined_at IS NULL) = (decline_reason IS NULL));

ALTER TABLE whitetower.catalog_reported_digests
  ADD COLUMN approved_by    uuid REFERENCES whitetower.principals (id),
  ADD COLUMN approved_at    timestamptz,
  ADD COLUMN declined_by    uuid REFERENCES whitetower.principals (id),
  ADD COLUMN declined_at    timestamptz,
  ADD COLUMN decline_reason text CHECK (char_length(decline_reason) BETWEEN 1 AND 1000),
  ADD CONSTRAINT catalog_reported_digests_approval CHECK ((approved_at IS NULL) = (approved_by IS NULL)),
  ADD CONSTRAINT catalog_reported_digests_decline
    CHECK ((declined_by IS NULL) = (declined_at IS NULL) AND (declined_at IS NULL) = (decline_reason IS NULL));

-- A pinned definition is one that a report brought for the tool, besides one
-- that the core stores; a pinned digest is one that the model's runtime
-- reported.
ALTER TABLE whitetower.catalog_tools
  ADD CONSTRAINT catalog_tools_pin_reported FOREIGN KEY (id, definition_sha256)
    REFERENCES whitetower.catalog_reported_definitions (tool_id, definition_sha256);
ALTER TABLE whitetower.catalog_models
  ADD CONSTRAINT catalog_models_pin_reported FOREIGN KEY (id, digest)
    REFERENCES whitetower.catalog_reported_digests (model_id, digest);

-- The arguments of a tool that policies may see (RFC-0002, section 7.5;
-- contracts, section 7.7): each by its path in the call's arguments, through
-- objects only, with its transform and its type as Cedar names it. Its name
-- is its path joined with ., followed by : and the transform when it has one,
-- so a property whose name holds . or : cannot be declared, and a name reads
-- only one way.
-- +goose StatementBegin
CREATE FUNCTION whitetower.catalog_argument_path(path text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
  SELECT cardinality(path) BETWEEN 1 AND 16 AND array_ndims(path) = 1 AND NOT EXISTS (
    SELECT FROM unnest(path) AS p(name)
    WHERE name IS NULL OR char_length(name) NOT BETWEEN 1 AND 256 OR name ~ '[.:\x01-\x1f\x7f]')
$$;
-- +goose StatementEnd
CREATE TABLE whitetower.catalog_tool_arguments (
  tool_id   uuid NOT NULL REFERENCES whitetower.catalog_tools (id),
  name      text NOT NULL,
  path      text[] NOT NULL CHECK (whitetower.catalog_argument_path(path)),
  transform text CHECK (transform IN ('lowercase', 'path', 'url_host', 'email_domain')),
  type      text NOT NULL CHECK (type IN ('String', 'Long', 'Bool', 'Set<String>', 'Set<Long>')),
  PRIMARY KEY (tool_id, name),
  CONSTRAINT catalog_tool_arguments_name CHECK (name = array_to_string(path, '.') || coalesce(':' || transform, '')),
  -- A transform applies to a string, and to each string of a set.
  CONSTRAINT catalog_tool_arguments_transform CHECK (transform IS NULL OR type IN ('String', 'Set<String>'))
);

-- An approved entry stays approved, and is never declined: a block or
-- disables restrict it at once (P1-16, steps 3 and 7).
-- +goose StatementBegin
CREATE FUNCTION whitetower.keep_catalog_approval() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.status = 'approved' AND (NEW.status <> 'approved' OR NEW.declined_at IS DISTINCT FROM OLD.declined_at) THEN
    RAISE EXCEPTION 'whitetower: approved entry % of %.% stays approved, and is never declined', OLD.id, TG_TABLE_SCHEMA, TG_TABLE_NAME
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER catalog_servers_keep_approval BEFORE UPDATE ON whitetower.catalog_servers
  FOR EACH ROW EXECUTE FUNCTION whitetower.keep_catalog_approval();
CREATE TRIGGER catalog_tools_keep_approval BEFORE UPDATE ON whitetower.catalog_tools
  FOR EACH ROW EXECUTE FUNCTION whitetower.keep_catalog_approval();
CREATE TRIGGER catalog_models_keep_approval BEFORE UPDATE ON whitetower.catalog_models
  FOR EACH ROW EXECUTE FUNCTION whitetower.keep_catalog_approval();

-- A tool of an MCP server is approved only once its server is. A server never
-- returns to discovered, so the check holds once made.
-- +goose StatementBegin
CREATE FUNCTION whitetower.approve_tool_of_approved_server() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT FROM whitetower.catalog_servers s WHERE s.id = NEW.server_id AND s.status = 'approved') THEN
    RAISE EXCEPTION 'whitetower: a tool of an MCP server is approved only once its server is'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER catalog_tools_of_approved_server
  BEFORE INSERT OR UPDATE OF status, server_id ON whitetower.catalog_tools
  FOR EACH ROW WHEN (NEW.status = 'approved' AND NEW.server_id IS NOT NULL)
  EXECUTE FUNCTION whitetower.approve_tool_of_approved_server();

-- Only an approved tool declares arguments, and never a built-in one, which
-- has no input schema to take their types from (contracts, section 6.11).
-- +goose StatementBegin
CREATE FUNCTION whitetower.declare_arguments_of_approved_tool() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT FROM whitetower.catalog_tools t WHERE t.id = NEW.tool_id AND t.status = 'approved' AND t.kind <> 'builtin') THEN
    RAISE EXCEPTION 'whitetower: only an approved tool that is not built-in declares arguments'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER catalog_tool_arguments_of_approved_tool BEFORE INSERT OR UPDATE ON whitetower.catalog_tool_arguments
  FOR EACH ROW EXECUTE FUNCTION whitetower.declare_arguments_of_approved_tool();

-- Only a person approves or declines (HUM-04).
-- +goose StatementBegin
CREATE FUNCTION whitetower.catalog_decided_by_person() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM whitetower.principals p
             WHERE p.id IN (NEW.approved_by, NEW.declined_by) AND p.kind <> 'human') THEN
    RAISE EXCEPTION 'whitetower: only a person approves or declines an entry, a definition or a digest of the catalog'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER catalog_servers_decided_by_person BEFORE INSERT OR UPDATE OF approved_by, declined_by ON whitetower.catalog_servers
  FOR EACH ROW EXECUTE FUNCTION whitetower.catalog_decided_by_person();
CREATE TRIGGER catalog_tools_decided_by_person BEFORE INSERT OR UPDATE OF approved_by, declined_by ON whitetower.catalog_tools
  FOR EACH ROW EXECUTE FUNCTION whitetower.catalog_decided_by_person();
CREATE TRIGGER catalog_models_decided_by_person BEFORE INSERT OR UPDATE OF approved_by, declined_by ON whitetower.catalog_models
  FOR EACH ROW EXECUTE FUNCTION whitetower.catalog_decided_by_person();
CREATE TRIGGER catalog_reported_definitions_decided_by_person
  BEFORE INSERT OR UPDATE OF approved_by, declined_by ON whitetower.catalog_reported_definitions
  FOR EACH ROW EXECUTE FUNCTION whitetower.catalog_decided_by_person();
CREATE TRIGGER catalog_reported_digests_decided_by_person
  BEFORE INSERT OR UPDATE OF approved_by, declined_by ON whitetower.catalog_reported_digests
  FOR EACH ROW EXECUTE FUNCTION whitetower.catalog_decided_by_person();

-- Privileges of the runtime role, table by table. A tool's declarations are
-- replaced as a whole when it is approved again.
GRANT SELECT, INSERT, DELETE ON whitetower.catalog_tool_arguments TO whitetower_runtime;
