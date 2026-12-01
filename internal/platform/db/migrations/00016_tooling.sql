-- +goose Up
-- Enablement and declared tooling (plan P1-16, pull request 2; RFC-0002,
-- sections 1, 5 and 10; domain model, section 3.9).
--
-- An agent may use only the tools and models enabled for it, each from a
-- request that a person approved who has no part in the agent (HUM-04): these
-- rules refuse an enablement written past the catalog, as reject_self_approval
-- and halt_release_two_people do for policies and halts. A disable takes
-- effect at once and is never undone: enabling again needs a new request.
-- What an agent is known to have comes from its enforcement points' reports
-- (pull request 3) or, for an agent without one, from what people declare
-- (CAT-08); neither approves, enables or unblocks anything (CORE-10).

-- Requests ------------------------------------------------------------------

-- A request to enable a tool, a model or an MCP server's approved tools for
-- an agent, decided once by a person.
CREATE TABLE whitetower.tooling_requests (
  id           uuid PRIMARY KEY,
  agent_id     uuid NOT NULL REFERENCES whitetower.agents (id),
  server_id    uuid REFERENCES whitetower.catalog_servers (id),
  tool_id      uuid REFERENCES whitetower.catalog_tools (id),
  model_id     uuid REFERENCES whitetower.catalog_models (id),
  reason       text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 1000),
  requested_by uuid NOT NULL REFERENCES whitetower.principals (id),
  requested_at timestamptz NOT NULL,
  status       text NOT NULL CHECK (status IN ('pending', 'approved', 'declined')),
  decided_by   uuid REFERENCES whitetower.principals (id),
  decided_at   timestamptz,
  -- The approver's comment, or the reason of a decline.
  comment      text CHECK (char_length(comment) BETWEEN 1 AND 1000),
  CONSTRAINT tooling_requests_one_entry CHECK (num_nonnulls(server_id, tool_id, model_id) = 1),
  CONSTRAINT tooling_requests_decision
    CHECK ((status = 'pending') = (decided_by IS NULL) AND (decided_by IS NULL) = (decided_at IS NULL)),
  CONSTRAINT tooling_requests_decline_explained CHECK (status <> 'declined' OR comment IS NOT NULL),
  -- Two different people (HUM-04, ST-81). A decline only denies, so the
  -- requester may decline their own request.
  CONSTRAINT tooling_requests_two_people CHECK (status <> 'approved' OR decided_by <> requested_by)
);
CREATE UNIQUE INDEX tooling_requests_one_pending ON whitetower.tooling_requests (agent_id, server_id, tool_id, model_id)
  NULLS NOT DISTINCT WHERE status = 'pending';
CREATE INDEX tooling_requests_by_agent ON whitetower.tooling_requests (agent_id, id);

-- The approved tools of the MCP server that a request names, as they were
-- when it was made: its approval enables those, and nothing that a reviewer
-- approved since.
CREATE TABLE whitetower.tooling_request_tools (
  request_id uuid NOT NULL REFERENCES whitetower.tooling_requests (id),
  tool_id    uuid NOT NULL REFERENCES whitetower.catalog_tools (id),
  PRIMARY KEY (request_id, tool_id)
);

-- A request is made pending, decided once by a person, and never changes
-- afterwards; nobody with a part in the agent approves it: not the requester,
-- nor anyone who is or ever was its primary owner or one of its delegates,
-- nor the creator of the agent or of its use case (the maintainer's decision
-- of 2026-11-30), as a review's sign-off (reviews_signoff_not_by_party).
-- +goose StatementBegin
CREATE FUNCTION whitetower.decide_tooling_request() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF OLD.status <> 'pending' THEN
      RAISE EXCEPTION 'whitetower: a request to enable tooling is decided once, and never changes afterwards'
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF (NEW.id, NEW.agent_id, NEW.server_id, NEW.tool_id, NEW.model_id, NEW.reason, NEW.requested_by, NEW.requested_at)
       IS DISTINCT FROM (OLD.id, OLD.agent_id, OLD.server_id, OLD.tool_id, OLD.model_id, OLD.reason, OLD.requested_by, OLD.requested_at) THEN
      RAISE EXCEPTION 'whitetower: what a request to enable tooling asks never changes'
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  ELSIF NEW.status <> 'pending' THEN
    RAISE EXCEPTION 'whitetower: a request to enable tooling is made pending, and decided afterwards'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF EXISTS (SELECT FROM whitetower.principals p
             WHERE p.id IN (NEW.requested_by, NEW.decided_by) AND p.kind <> 'human') THEN
    RAISE EXCEPTION 'whitetower: only a person requests enabling tooling, or decides a request'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NEW.status = 'approved'
     AND (NEW.decided_by = NEW.requested_by
          OR EXISTS (SELECT FROM whitetower.agent_owners o
                     WHERE o.agent_id = NEW.agent_id AND o.principal_id = NEW.decided_by)
          OR EXISTS (SELECT FROM whitetower.agents a
                     JOIN whitetower.use_cases u ON u.id = a.use_case_id
                     WHERE a.id = NEW.agent_id AND NEW.decided_by IN (a.created_by, u.created_by))) THEN
    RAISE EXCEPTION 'whitetower: nobody approves enabling tooling for an agent they requested it for, own, delegate for, ever did, or created, nor for one whose use case they created'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER tooling_requests_decided_once BEFORE INSERT OR UPDATE ON whitetower.tooling_requests
  FOR EACH ROW EXECUTE FUNCTION whitetower.decide_tooling_request();
CREATE TRIGGER tooling_requests_never_deleted BEFORE DELETE ON whitetower.tooling_requests
  FOR EACH ROW EXECUTE FUNCTION whitetower.reject_change();
CREATE TRIGGER tooling_requests_no_truncate BEFORE TRUNCATE ON whitetower.tooling_requests
  FOR EACH STATEMENT EXECUTE FUNCTION whitetower.reject_change();

-- The tools of a request are recorded with it, while it is pending, and are
-- approved tools of the server it names.
-- +goose StatementBegin
CREATE FUNCTION whitetower.record_tooling_request_tool() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT FROM whitetower.tooling_requests r
                 JOIN whitetower.catalog_tools t ON t.server_id = r.server_id
                 WHERE r.id = NEW.request_id AND r.status = 'pending'
                   AND t.id = NEW.tool_id AND t.status = 'approved') THEN
    RAISE EXCEPTION 'whitetower: a request names only approved tools of the server it names, and only while it is pending'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER tooling_request_tools_of_server BEFORE INSERT ON whitetower.tooling_request_tools
  FOR EACH ROW EXECUTE FUNCTION whitetower.record_tooling_request_tool();
CREATE TRIGGER tooling_request_tools_append_only BEFORE UPDATE OR DELETE ON whitetower.tooling_request_tools
  FOR EACH ROW EXECUTE FUNCTION whitetower.reject_change();
CREATE TRIGGER tooling_request_tools_no_truncate BEFORE TRUNCATE ON whitetower.tooling_request_tools
  FOR EACH STATEMENT EXECUTE FUNCTION whitetower.reject_change();

-- Enablement -----------------------------------------------------------------

-- The tools and models enabled for an agent, each from an approved request,
-- and their disables. An agent is enabled to use tools and models, so a row
-- names exactly one of them; a server shows as enabled when one of its tools
-- is. Enabled does not mean usable: the catalog check still denies what a
-- block covers, and a definition or a digest that changed since approval
-- (RFC-0002, section 7.1). A job keeps last_used_at from the audit log's
-- allowed decisions, never a write per decision (CAT-09).
CREATE TABLE whitetower.agent_tooling (
  id             uuid PRIMARY KEY,
  agent_id       uuid NOT NULL REFERENCES whitetower.agents (id),
  tool_id        uuid REFERENCES whitetower.catalog_tools (id),
  model_id       uuid REFERENCES whitetower.catalog_models (id),
  request_id     uuid NOT NULL REFERENCES whitetower.tooling_requests (id),
  enabled_at     timestamptz NOT NULL,
  disabled_by    uuid REFERENCES whitetower.principals (id),
  disabled_at    timestamptz,
  disable_reason text CHECK (char_length(disable_reason) BETWEEN 1 AND 1000),
  last_used_at   timestamptz,
  CONSTRAINT agent_tooling_one_entry CHECK (num_nonnulls(tool_id, model_id) = 1),
  CONSTRAINT agent_tooling_disable
    CHECK ((disabled_by IS NULL) = (disabled_at IS NULL) AND (disabled_at IS NULL) = (disable_reason IS NULL))
);
CREATE UNIQUE INDEX agent_tooling_one_enabled ON whitetower.agent_tooling (agent_id, tool_id, model_id)
  NULLS NOT DISTINCT WHERE disabled_at IS NULL;
CREATE INDEX agent_tooling_by_agent ON whitetower.agent_tooling (agent_id, id);
CREATE INDEX agent_tooling_by_request ON whitetower.agent_tooling (request_id);

-- An entry is enabled only from an approved request of its agent that names
-- it, or that names its server and recorded it; only an approved entry, never
-- for a retired or rejected agent, and never by a request made before the
-- entry was last disabled for the agent, which asks again.
-- +goose StatementBegin
CREATE FUNCTION whitetower.enable_from_approved_request() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.disabled_at IS NOT NULL THEN
    RAISE EXCEPTION 'whitetower: an enablement is recorded enabled, and disabled afterwards'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NOT EXISTS (SELECT FROM whitetower.tooling_requests r
                 WHERE r.id = NEW.request_id AND r.agent_id = NEW.agent_id AND r.status = 'approved'
                   AND (r.tool_id = NEW.tool_id OR r.model_id = NEW.model_id
                        OR EXISTS (SELECT FROM whitetower.tooling_request_tools rt
                                   WHERE rt.request_id = r.id AND rt.tool_id = NEW.tool_id))) THEN
    RAISE EXCEPTION 'whitetower: tooling is enabled only from an approved request that names it'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NOT EXISTS (SELECT FROM whitetower.catalog_tools t WHERE t.id = NEW.tool_id AND t.status = 'approved')
     AND NOT EXISTS (SELECT FROM whitetower.catalog_models m WHERE m.id = NEW.model_id AND m.status = 'approved') THEN
    RAISE EXCEPTION 'whitetower: only an approved entry of the catalog is enabled'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF EXISTS (SELECT FROM whitetower.agents a WHERE a.id = NEW.agent_id AND a.lifecycle_state IN ('retired', 'rejected')) THEN
    RAISE EXCEPTION 'whitetower: nothing is enabled for a retired or rejected agent'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF EXISTS (SELECT FROM whitetower.agent_tooling d
             JOIN whitetower.tooling_requests r ON r.id = NEW.request_id
             WHERE d.agent_id = NEW.agent_id AND d.tool_id IS NOT DISTINCT FROM NEW.tool_id
               AND d.model_id IS NOT DISTINCT FROM NEW.model_id AND d.disabled_at > r.requested_at) THEN
    RAISE EXCEPTION 'whitetower: an entry disabled after a request was made is enabled only by a new request'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER agent_tooling_from_approved_request BEFORE INSERT ON whitetower.agent_tooling
  FOR EACH ROW EXECUTE FUNCTION whitetower.enable_from_approved_request();

-- What an enablement enabled never changes, and a disabled one stays as it
-- was disabled: enabling again needs a new request. Only its last use moves.
-- +goose StatementBegin
CREATE FUNCTION whitetower.keep_agent_tooling() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.id, NEW.agent_id, NEW.tool_id, NEW.model_id, NEW.request_id, NEW.enabled_at)
     IS DISTINCT FROM (OLD.id, OLD.agent_id, OLD.tool_id, OLD.model_id, OLD.request_id, OLD.enabled_at) THEN
    RAISE EXCEPTION 'whitetower: what an enablement enabled never changes'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF OLD.disabled_at IS NOT NULL
     AND (NEW.disabled_by, NEW.disabled_at, NEW.disable_reason) IS DISTINCT FROM (OLD.disabled_by, OLD.disabled_at, OLD.disable_reason) THEN
    RAISE EXCEPTION 'whitetower: a disabled enablement is never enabled again: enabling again needs a new request'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER agent_tooling_kept BEFORE UPDATE ON whitetower.agent_tooling
  FOR EACH ROW EXECUTE FUNCTION whitetower.keep_agent_tooling();
CREATE TRIGGER agent_tooling_never_deleted BEFORE DELETE ON whitetower.agent_tooling
  FOR EACH ROW EXECUTE FUNCTION whitetower.reject_change();
CREATE TRIGGER agent_tooling_no_truncate BEFORE TRUNCATE ON whitetower.agent_tooling
  FOR EACH STATEMENT EXECUTE FUNCTION whitetower.reject_change();

-- Observations and declarations ------------------------------------------------

-- The tooling that people declared for an agent without an enforcement point,
-- as they declared it, with the version that a new declaration names
-- (API-03). Nothing enforces it (CAT-08).
CREATE TABLE whitetower.tooling_declarations (
  agent_id    uuid PRIMARY KEY REFERENCES whitetower.agents (id),
  declaration jsonb NOT NULL CHECK (jsonb_typeof(declaration) = 'object'),
  declared_by uuid NOT NULL REFERENCES whitetower.principals (id),
  declared_at timestamptz NOT NULL,
  version     bigint NOT NULL CHECK (version >= 1)
);

-- Only a person declares an agent's tooling.
-- +goose StatementBegin
CREATE FUNCTION whitetower.tooling_declared_by_person() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT FROM whitetower.principals p WHERE p.id = NEW.declared_by AND p.kind = 'human') THEN
    RAISE EXCEPTION 'whitetower: only a person declares the tooling of an agent'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER tooling_declarations_by_person BEFORE INSERT OR UPDATE OF declared_by ON whitetower.tooling_declarations
  FOR EACH ROW EXECUTE FUNCTION whitetower.tooling_declared_by_person();

-- What each agent is known to have, per entry and source: an instance's
-- reports (pull request 3), or a person's declaration. What a source's latest
-- report or declaration leaves out is marked as no longer observed, never
-- deleted. A report's tool records its origin and definition hash, and a
-- report's model its digest; a declaration records none of them.
CREATE TABLE whitetower.tooling_observations (
  id                uuid PRIMARY KEY,
  agent_id          uuid NOT NULL REFERENCES whitetower.agents (id),
  server_id         uuid REFERENCES whitetower.catalog_servers (id),
  tool_id           uuid REFERENCES whitetower.catalog_tools (id),
  model_id          uuid REFERENCES whitetower.catalog_models (id),
  instance_id       uuid REFERENCES whitetower.module_instances (id),
  declared_by       uuid REFERENCES whitetower.principals (id),
  origin            text CHECK (origin IN ('agent', 'provider')),
  definition_sha256 bytea CHECK (octet_length(definition_sha256) = 32),
  digest            text CHECK (octet_length(digest) BETWEEN 1 AND 128),
  first_seen_at     timestamptz NOT NULL,
  last_seen_at      timestamptz NOT NULL,
  ended_at          timestamptz,
  CONSTRAINT tooling_observations_one_entry CHECK (num_nonnulls(server_id, tool_id, model_id) = 1),
  CONSTRAINT tooling_observations_one_source CHECK (num_nonnulls(instance_id, declared_by) = 1),
  CONSTRAINT tooling_observations_reported CHECK (
    (origin IS NULL OR (tool_id IS NOT NULL AND instance_id IS NOT NULL))
    AND (definition_sha256 IS NULL OR (tool_id IS NOT NULL AND instance_id IS NOT NULL))
    AND (digest IS NULL OR (model_id IS NOT NULL AND instance_id IS NOT NULL))),
  CONSTRAINT tooling_observations_seen CHECK (first_seen_at <= last_seen_at)
);
CREATE UNIQUE INDEX tooling_observations_one_per_source ON whitetower.tooling_observations
  (agent_id, server_id, tool_id, model_id, instance_id, declared_by) NULLS NOT DISTINCT;

-- The inbox ----------------------------------------------------------------------

-- The catalog's items (P1-04, step 10): an entry, a definition or a digest
-- that waits for review, one open item per entry; a request to enable
-- tooling; and a request to lift a block, from pull request 6.
ALTER TABLE whitetower.inbox_items DROP CONSTRAINT inbox_items_kind_check;
ALTER TABLE whitetower.inbox_items ADD CONSTRAINT inbox_items_kind_check CHECK (kind IN (
  'use_case_validation', 'policy_approval', 'review_due', 'review_signoff',
  'halt_release', 'ownership_transfer', 'module_approval',
  'catalog_review', 'tooling_request', 'unblock_request'));
CREATE UNIQUE INDEX inbox_items_one_open_catalog_review ON whitetower.inbox_items (subject_type, subject_id)
  WHERE kind = 'catalog_review' AND resolved_at IS NULL;

-- Settings and the last-use job ------------------------------------------------------

-- Domain model, section 5. Both are read at use: the first by reviews, and
-- catalog.pending_entries_per_agent, which bounds what one agent's reports
-- and declarations bring that waits for review (DC-10), by declarations, and
-- by reports from pull request 3.
INSERT INTO whitetower.settings (key, value) VALUES
  ('lifecycle.review_unused_tooling_days', '90'),
  ('catalog.pending_entries_per_agent', '{"servers": 256, "tools": 4096, "models": 256, "definitions": 4096, "digests": 4096}');

-- What waits for review that each agent brought, which the bound counts and
-- a decline of everything an agent brought declines.
CREATE INDEX catalog_servers_pending_from ON whitetower.catalog_servers (first_agent_id)
  WHERE status = 'discovered' AND declined_at IS NULL;
CREATE INDEX catalog_tools_pending_from ON whitetower.catalog_tools (first_agent_id)
  WHERE status = 'discovered' AND declined_at IS NULL;
CREATE INDEX catalog_models_pending_from ON whitetower.catalog_models (first_agent_id)
  WHERE status = 'discovered' AND declined_at IS NULL;
CREATE INDEX catalog_reported_definitions_pending_from ON whitetower.catalog_reported_definitions (first_agent_id)
  WHERE approved_at IS NULL AND declined_at IS NULL;
CREATE INDEX catalog_reported_digests_pending_from ON whitetower.catalog_reported_digests (first_agent_id)
  WHERE approved_at IS NULL AND declined_at IS NULL;

-- The position up to which a job that reads a sequence has read it, so that
-- its next run goes on from there: for the job that keeps
-- agent_tooling.last_used_at, a leaf index of the audit log.
ALTER TABLE whitetower.job_state ADD COLUMN read_up_to bigint;

-- The job starts at the newest leaf, -1 for an empty log. Nothing was enabled
-- before this migration, so no leaf before it can record a use of an enabled
-- entry, and a deployment's first run does not read its whole audit log.
INSERT INTO whitetower.job_state (name, read_up_to)
SELECT 'tooling-last-used', coalesce(max(leaf_index), -1) FROM whitetower.audit_leaves;

-- Privileges of the runtime role, table by table. Nothing deletes a request,
-- an enablement or an observation. The last-use job reads audit_leaves and
-- audit_events, which the runtime role reads already.
GRANT SELECT, INSERT, UPDATE ON
  whitetower.tooling_requests, whitetower.agent_tooling, whitetower.tooling_declarations,
  whitetower.tooling_observations
  TO whitetower_runtime;
GRANT SELECT, INSERT ON whitetower.tooling_request_tools TO whitetower_runtime;
