-- +goose Up
-- The inbox (plan P1-04, pull request 7; UI-09): the agent each item is
-- about, the notices that ask for no action, and who dismissed which notice.
--
-- An item is work or a notice. Work leaves every inbox once someone handles
-- it. A notice is never handled: each person it reaches has their own copy,
-- and dismisses it from their own inbox only (the maintainer's decision of
-- 2026-10-22; plan P1-17, step 4).

-- The kinds of notices: the advisory committee's decision on a proposal, to
-- its primary owner (T4 to T6); an agent that White Tower suspended because
-- its owner left or its review lapsed, to the advisory committee and the
-- operators (T11); and a service account created with the steering, advisory
-- or operator role, to the steering committee (threat model, DC-4).
ALTER TABLE whitetower.inbox_items DROP CONSTRAINT inbox_items_kind_check;
ALTER TABLE whitetower.inbox_items ADD CONSTRAINT inbox_items_kind_check CHECK (kind IN (
  'use_case_validation', 'policy_approval', 'review_due', 'review_signoff',
  'halt_release', 'ownership_transfer', 'module_approval',
  'catalog_review', 'tooling_request', 'unblock_request',
  'agent_changes_requested', 'agent_rejected', 'agent_validated', 'agent_suspended', 'role_granted'));

-- The agent that an item is about, when there is one: the agent itself, or
-- the agent of its review, its ownership transfer, its request to enable
-- tooling or its own tool of the catalog. It never changes, so every writer
-- sets it when it adds the item, and the inbox hides an item about an agent
-- that its reader may not see without reading the subject's table.
ALTER TABLE whitetower.inbox_items ADD COLUMN agent_id uuid REFERENCES whitetower.agents (id);
UPDATE whitetower.inbox_items i SET agent_id = CASE i.subject_type
  WHEN 'agent' THEN i.subject_id
  WHEN 'review' THEN (SELECT r.agent_id FROM whitetower.reviews r WHERE r.id = i.subject_id)
  WHEN 'ownership_transfer' THEN (SELECT t.agent_id FROM whitetower.ownership_transfers t WHERE t.id = i.subject_id)
  WHEN 'tooling_request' THEN (SELECT q.agent_id FROM whitetower.tooling_requests q WHERE q.id = i.subject_id)
  WHEN 'catalog_tool' THEN (SELECT c.agent_id FROM whitetower.catalog_tools c WHERE c.id = i.subject_id)
END;
-- The open items of an agent, which a rejection, a retirement and a change
-- of its primary owner find by agent.
CREATE INDEX inbox_items_open_by_agent ON whitetower.inbox_items (agent_id, kind)
  WHERE resolved_at IS NULL;

-- Who dismissed which notice, and when, from the application's clock: a
-- person's copy of a notice leaves their inbox once they dismiss it. A
-- dismissal is never undone, and the audit log records each one
-- (whitetower.inbox.item_dismissed.v1).
CREATE TABLE whitetower.inbox_dismissals (
  item_id      uuid NOT NULL REFERENCES whitetower.inbox_items (id),
  principal_id uuid NOT NULL REFERENCES whitetower.principals (id),
  dismissed_at timestamptz NOT NULL,
  PRIMARY KEY (item_id, principal_id)
);

-- A dismissal written past the inventory is refused as the inventory refuses
-- it: of work, which leaves the inbox only once someone handles it; of an
-- item that someone handled; of a copy addressed to someone else; and by
-- anyone but a person, since items addressed to a role reach people only.
-- The roles that a person holds come from the identity provider and the
-- configuration, which the database does not know: the inventory checks
-- that the item is addressed to one of them.
-- +goose StatementBegin
CREATE FUNCTION whitetower.check_inbox_dismissal() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  item record;
BEGIN
  SELECT i.kind, i.principal_id, i.resolved_at INTO item
  FROM whitetower.inbox_items i WHERE i.id = NEW.item_id;
  IF item.kind NOT IN ('agent_changes_requested', 'agent_rejected', 'agent_validated', 'agent_suspended', 'role_granted') THEN
    RAISE EXCEPTION 'whitetower: only a notice is dismissed; work leaves the inbox once someone handles it'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF item.resolved_at IS NOT NULL THEN
    RAISE EXCEPTION 'whitetower: an item that someone handled is in no inbox, and is not dismissed'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF item.principal_id IS NOT NULL AND item.principal_id <> NEW.principal_id THEN
    RAISE EXCEPTION 'whitetower: nobody dismisses a copy addressed to someone else'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NOT EXISTS (SELECT FROM whitetower.principals p WHERE p.id = NEW.principal_id AND p.kind = 'human') THEN
    RAISE EXCEPTION 'whitetower: only a person dismisses a notice'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER inbox_dismissals_checked BEFORE INSERT ON whitetower.inbox_dismissals
  FOR EACH ROW EXECUTE FUNCTION whitetower.check_inbox_dismissal();
CREATE TRIGGER inbox_dismissals_append_only BEFORE UPDATE OR DELETE ON whitetower.inbox_dismissals
  FOR EACH ROW EXECUTE FUNCTION whitetower.reject_change();
CREATE TRIGGER inbox_dismissals_no_truncate BEFORE TRUNCATE ON whitetower.inbox_dismissals
  FOR EACH STATEMENT EXECUTE FUNCTION whitetower.reject_change();

-- Privileges of the runtime role: append-only.
GRANT SELECT, INSERT ON whitetower.inbox_dismissals TO whitetower_runtime;
