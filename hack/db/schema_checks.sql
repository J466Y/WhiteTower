-- Checks the invariants the database itself enforces (plan P0-02, step 7).
-- Run as a superuser on a database where the migrations have been applied:
--   psql -v ON_ERROR_STOP=1 -f hack/db/schema_checks.sql
-- Every block raises an exception, and psql stops, if an invariant is broken.
-- P1-01 turns these checks into Go integration tests.

\set QUIET on
SET client_min_messages = notice;

-- A login role for the core, member of the runtime group role.
DROP ROLE IF EXISTS wt_app;
CREATE ROLE wt_app LOGIN IN ROLE whitetower_runtime;

-- Fixture data, created by the runtime role as the core would.
SET ROLE wt_app;
INSERT INTO whitetower.principals (id, kind, issuer, subject, display_name, email) VALUES
  ('00000000-0000-7000-8000-000000000001', 'human', 'http://idp', 'olivia', 'Olivia Owner', 'owner@example.test'),
  ('00000000-0000-7000-8000-000000000002', 'human', 'http://idp', 'alex', 'Alex Advisory', 'advisory@example.test'),
  ('00000000-0000-7000-8000-000000000003', 'human', 'http://idp', 'omar', 'Omar Operator', 'operator@example.test');
INSERT INTO whitetower.use_cases (id, title, description, business_justification, created_by) VALUES
  ('00000000-0000-7000-8000-000000000010', 'Invoice triage', 'Sorts incoming invoices', 'Saves time',
   '00000000-0000-7000-8000-000000000001');
INSERT INTO whitetower.agents (id, slug, name, description, kind, risk_tier, use_case_id, created_by) VALUES
  ('00000000-0000-7000-8000-000000000020', 'invoice-triage', 'Invoice triage', 'Sorts invoices', 'in_house', 'high',
   '00000000-0000-7000-8000-000000000010', '00000000-0000-7000-8000-000000000001');
INSERT INTO whitetower.agent_owners (id, agent_id, principal_id, role, assigned_by) VALUES
  (gen_random_uuid(), '00000000-0000-7000-8000-000000000020', '00000000-0000-7000-8000-000000000001', 'primary',
   '00000000-0000-7000-8000-000000000001');
INSERT INTO whitetower.audit_events (id, source, event_id, type, event_time, actor_type, actor_id, action, outcome, canonical)
  VALUES (gen_random_uuid(), 'core', 'evt-1', 'whitetower.agent.created.v1', now(), 'human',
          '00000000-0000-7000-8000-000000000001', 'agent.create', 'success', convert_to('{}', 'UTF8'));
INSERT INTO whitetower.lifecycle_transitions (id, agent_id, action, from_state, to_state, actor_type, actor_id, state_version)
  VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000020', 'create', NULL, 'draft', 'human',
          '00000000-0000-7000-8000-000000000001', whitetower.next_governance_version());
INSERT INTO whitetower.outbox (topic, payload) VALUES ('test', '{}');
SELECT whitetower.ensure_audit_partitions(6);
RESET ROLE;

-- Helper: runs a statement and requires it to fail with the given SQLSTATE.
CREATE FUNCTION pg_temp.must_fail(what text, stmt text, expected text) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE stmt;
  RAISE EXCEPTION 'CHECK FAILED: % was allowed', what;
EXCEPTION WHEN OTHERS THEN
  IF SQLSTATE = 'P0001' AND SQLERRM LIKE 'CHECK FAILED%' THEN
    RAISE;
  END IF;
  IF SQLSTATE <> expected THEN
    RAISE EXCEPTION 'CHECK FAILED: % failed with % (%) instead of %', what, SQLSTATE, SQLERRM, expected;
  END IF;
  RAISE NOTICE 'ok: % (%)', what, SQLSTATE;
END
$$;
GRANT EXECUTE ON FUNCTION pg_temp.must_fail(text, text, text) TO wt_app;

-- 1. The runtime role cannot change or delete audit evidence.
SET ROLE wt_app;
SELECT pg_temp.must_fail('runtime role updates an audit event',
  $$UPDATE whitetower.audit_events SET action = 'tampered'$$, '42501');
SELECT pg_temp.must_fail('runtime role deletes an audit event',
  $$DELETE FROM whitetower.audit_events$$, '42501');
SELECT pg_temp.must_fail('runtime role truncates the audit events',
  $$TRUNCATE whitetower.audit_events$$, '42501');
SELECT pg_temp.must_fail('runtime role deletes a Merkle tree hash',
  $$DELETE FROM whitetower.audit_tree_hashes$$, '42501');
SELECT pg_temp.must_fail('runtime role deletes an agent',
  $$DELETE FROM whitetower.agents$$, '42501');
SELECT pg_temp.must_fail('runtime role creates a table',
  $$CREATE TABLE whitetower.backdoor (id int)$$, '42501');
RESET ROLE;

-- 2. Not even the owner can rewrite audit evidence without disabling triggers.
SELECT pg_temp.must_fail('owner updates an audit event',
  $$UPDATE whitetower.audit_events SET action = 'tampered'$$, '42501');
SELECT pg_temp.must_fail('owner deletes an audit event',
  $$DELETE FROM whitetower.audit_events$$, '42501');
SELECT pg_temp.must_fail('owner truncates the audit leaves',
  $$TRUNCATE whitetower.audit_leaves$$, '42501');
SELECT pg_temp.must_fail('owner rewrites the lifecycle history',
  $$UPDATE whitetower.lifecycle_transitions SET to_state = 'active'$$, '42501');
SELECT pg_temp.must_fail('owner truncates the audit events',
  $$TRUNCATE whitetower.audit_events$$, '42501');
SELECT pg_temp.must_fail('owner truncates the lifecycle history',
  $$TRUNCATE whitetower.lifecycle_transitions CASCADE$$, '42501');

-- 3. Separation of duties and two-person rules.
SET ROLE wt_app;
INSERT INTO whitetower.policies (id, name, scope, agent_id, language, created_by) VALUES
  ('00000000-0000-7000-8000-000000000030', 'invoice-triage tools', 'agent',
   '00000000-0000-7000-8000-000000000020', 'cedar', '00000000-0000-7000-8000-000000000001');
INSERT INTO whitetower.policy_versions (id, policy_id, version_number, content, content_sha256, status, author_id) VALUES
  ('00000000-0000-7000-8000-000000000031', '00000000-0000-7000-8000-000000000030', 1, 'permit(principal, action, resource);',
   sha256(convert_to('permit(principal, action, resource);', 'UTF8')), 'submitted', '00000000-0000-7000-8000-000000000001');
SELECT pg_temp.must_fail('the author approves their own policy version',
  $$INSERT INTO whitetower.policy_approvals (id, policy_version_id, approver_id, approver_role, decision)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000031', '00000000-0000-7000-8000-000000000001', 'advisory', 'approved')$$,
  '42501');
INSERT INTO whitetower.policy_approvals (id, policy_version_id, approver_id, approver_role, decision)
  VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000031', '00000000-0000-7000-8000-000000000002', 'advisory', 'approved');
SELECT pg_temp.must_fail('a submitted policy version changes its content',
  $$UPDATE whitetower.policy_versions SET content = 'permit(principal, action, resource) when { true };'
    WHERE id = '00000000-0000-7000-8000-000000000031'$$, '23000');

INSERT INTO whitetower.halts (id, scope, agent_id, reason, issued_by_type, issued_by, state_version) VALUES
  ('00000000-0000-7000-8000-000000000040', 'agent', '00000000-0000-7000-8000-000000000020', 'suspected exfiltration',
   'human', '00000000-0000-7000-8000-000000000003', whitetower.next_governance_version());
SELECT pg_temp.must_fail('a halt is released without an approved request',
  $$UPDATE whitetower.halts SET status = 'released', released_at = now()
    WHERE id = '00000000-0000-7000-8000-000000000040'$$, '42501');
SELECT pg_temp.must_fail('the requester approves their own release',
  $$INSERT INTO whitetower.halt_release_requests (id, halt_id, reason, requested_by, status, decided_by, decided_at)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000040', 'false alarm',
            '00000000-0000-7000-8000-000000000001', 'approved', '00000000-0000-7000-8000-000000000001', now())$$,
  '23514');
INSERT INTO whitetower.halt_release_requests (id, halt_id, reason, requested_by, status, decided_by, decided_at)
  VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000040', 'false alarm',
          '00000000-0000-7000-8000-000000000001', 'approved', '00000000-0000-7000-8000-000000000002', now());
UPDATE whitetower.halts SET status = 'released', released_at = now() WHERE id = '00000000-0000-7000-8000-000000000040';
SELECT pg_temp.must_fail('a released halt is reopened',
  $$UPDATE whitetower.halts SET status = 'propagating', released_at = NULL
    WHERE id = '00000000-0000-7000-8000-000000000040'$$, '23000');

-- A periodic review is signed off by someone independent of its agent
-- (plan P1-04, pull request 5a).
INSERT INTO whitetower.reviews (id, agent_id, due_at, grace_ends_at, status, completed_by, completed_at, signoff_required)
  VALUES ('00000000-0000-7000-8000-000000000060', '00000000-0000-7000-8000-000000000020', now(), now(), 'awaiting_signoff',
          '00000000-0000-7000-8000-000000000001', now(), true);
SELECT pg_temp.must_fail('the agent''s owner signs off its review',
  $$UPDATE whitetower.reviews SET status = 'completed', signed_off_by = '00000000-0000-7000-8000-000000000001',
    signed_off_at = now() WHERE id = '00000000-0000-7000-8000-000000000060'$$, '42501');
SELECT pg_temp.must_fail('a review signed off before anyone completed it',
  $$UPDATE whitetower.reviews SET completed_by = NULL, signed_off_by = '00000000-0000-7000-8000-000000000002',
    signed_off_at = now() WHERE id = '00000000-0000-7000-8000-000000000060'$$, '42501');
UPDATE whitetower.reviews SET status = 'completed', signed_off_by = '00000000-0000-7000-8000-000000000002', signed_off_at = now()
  WHERE id = '00000000-0000-7000-8000-000000000060';

-- Each person dismisses their own copy of a notice, and nothing else (plan
-- P1-04, pull request 7).
INSERT INTO whitetower.inbox_items (id, principal_id, kind, subject_type, subject_id, agent_id) VALUES
  ('00000000-0000-7000-8000-000000000070', '00000000-0000-7000-8000-000000000001', 'agent_validated', 'agent',
   '00000000-0000-7000-8000-000000000020', '00000000-0000-7000-8000-000000000020');
INSERT INTO whitetower.inbox_items (id, role, kind, subject_type, subject_id, agent_id) VALUES
  ('00000000-0000-7000-8000-000000000071', 'advisory', 'use_case_validation', 'agent',
   '00000000-0000-7000-8000-000000000020', '00000000-0000-7000-8000-000000000020');
SELECT pg_temp.must_fail('someone dismisses another person''s copy of a notice',
  $$INSERT INTO whitetower.inbox_dismissals (item_id, principal_id, dismissed_at)
    VALUES ('00000000-0000-7000-8000-000000000070', '00000000-0000-7000-8000-000000000002', now())$$, '42501');
SELECT pg_temp.must_fail('a work item is dismissed',
  $$INSERT INTO whitetower.inbox_dismissals (item_id, principal_id, dismissed_at)
    VALUES ('00000000-0000-7000-8000-000000000071', '00000000-0000-7000-8000-000000000002', now())$$, '23000');
INSERT INTO whitetower.inbox_dismissals (item_id, principal_id, dismissed_at)
  VALUES ('00000000-0000-7000-8000-000000000070', '00000000-0000-7000-8000-000000000001', now());
SELECT pg_temp.must_fail('runtime role takes a dismissal back',
  $$DELETE FROM whitetower.inbox_dismissals$$, '42501');
RESET ROLE;
SELECT pg_temp.must_fail('owner takes a dismissal back',
  $$DELETE FROM whitetower.inbox_dismissals$$, '42501');
SET ROLE wt_app;

-- 4. Structural invariants.
SELECT pg_temp.must_fail('a second primary owner',
  $$INSERT INTO whitetower.agent_owners (id, agent_id, principal_id, role, assigned_by)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000020', '00000000-0000-7000-8000-000000000003',
            'primary', '00000000-0000-7000-8000-000000000003')$$, '23505');
SELECT pg_temp.must_fail('a private key stored as an agent credential',
  $$INSERT INTO whitetower.machine_credentials (id, agent_id, key_id, public_jwk, algorithm, thumbprint, environment, created_by)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000020', 'k1',
            '{"kty":"OKP","crv":"Ed25519","x":"abc","d":"secret"}', 'EdDSA', 'tp-1', 'production',
            '00000000-0000-7000-8000-000000000001')$$, '23514');
SELECT pg_temp.must_fail('an agent suspended without a reason',
  $$UPDATE whitetower.agents SET lifecycle_state = 'suspended' WHERE slug = 'invoice-triage'$$, '23514');
SELECT pg_temp.must_fail('an agent becomes ready without a declared harness',
  $$UPDATE whitetower.agents SET lifecycle_state = 'ready' WHERE slug = 'invoice-triage'$$, '23514');
SELECT pg_temp.must_fail('a halted agent without a halt',
  $$INSERT INTO whitetower.governance_state (agent_id, lifecycle_state, run_state, lease_ttl_seconds, state_version)
    VALUES ('00000000-0000-7000-8000-000000000020', 'draft', 'halted', 30, 1)$$, '23514');
SELECT pg_temp.must_fail('a lease shorter than 10 seconds',
  $$INSERT INTO whitetower.governance_state (agent_id, lifecycle_state, lease_ttl_seconds, state_version)
    VALUES ('00000000-0000-7000-8000-000000000020', 'draft', 5, 1)$$, '23514');
-- The history names service accounts as such, and no other kind of actor.
INSERT INTO whitetower.lifecycle_transitions (id, agent_id, action, from_state, to_state, actor_type, actor_id, state_version)
  VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000020', 'submit', 'draft', 'proposed', 'service_account',
          '00000000-0000-7000-8000-000000000001', whitetower.next_governance_version());
SELECT pg_temp.must_fail('a transition by an unknown kind of actor',
  $$INSERT INTO whitetower.lifecycle_transitions (id, agent_id, action, to_state, actor_type, actor_id, state_version)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000020', 'submit', 'proposed', 'robot',
            '00000000-0000-7000-8000-000000000001', whitetower.next_governance_version())$$, '23514');
SELECT pg_temp.must_fail('an agent slug with capitals',
  $$INSERT INTO whitetower.agents (id, slug, name, description, kind, risk_tier, use_case_id, created_by)
    VALUES (gen_random_uuid(), 'Invoice', 'x', 'x', 'in_house', 'low', '00000000-0000-7000-8000-000000000010',
            '00000000-0000-7000-8000-000000000001')$$, '23514');

-- A cluster's network quarantine module is bound to every agent (KIL-10).
INSERT INTO whitetower.modules (id, slug, identity, agents, registered_by, registered_at, updated_at)
  VALUES ('00000000-0000-7000-8000-000000000050', 'k8s-quarantine', 'module', 'all',
          '00000000-0000-7000-8000-000000000003', now(), now());
INSERT INTO whitetower.module_agent_bindings (id, module_id, scope, created_by)
  VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000050', 'all', '00000000-0000-7000-8000-000000000003');
INSERT INTO whitetower.module_instances (id, module_id, instance_key, identity_kind, module_version, contract_version,
                                         status, lease_ttl_seconds, connected_at, last_seen_at)
  VALUES ('00000000-0000-7000-8000-000000000051', '00000000-0000-7000-8000-000000000050', 'kind/quarantine-0', 'module',
          '0.1.0', 'v1alpha1', 'connected', 30, now(), now());
SELECT pg_temp.must_fail('a binding to all agents that names one agent',
  $$INSERT INTO whitetower.module_agent_bindings (id, module_id, scope, agent_id, created_by)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000050', 'all', '00000000-0000-7000-8000-000000000020',
            '00000000-0000-7000-8000-000000000003')$$, '23514');
SELECT pg_temp.must_fail('a second active binding to all agents',
  $$INSERT INTO whitetower.module_agent_bindings (id, module_id, scope, created_by)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000050', 'all', '00000000-0000-7000-8000-000000000003')$$,
  '23505');
SELECT pg_temp.must_fail('a negative count of quarantined workloads',
  $$INSERT INTO whitetower.halt_acks (halt_id, instance_id, agent_id, expected, quarantined_at, quarantined_workloads)
    VALUES ('00000000-0000-7000-8000-000000000040', '00000000-0000-7000-8000-000000000051',
            '00000000-0000-7000-8000-000000000020', true, now(), -1)$$, '23514');
RESET ROLE;

-- 5. Partitions exist for the months ahead.
DO $$
DECLARE n int;
BEGIN
  SELECT count(*) INTO n FROM pg_inherits WHERE inhparent = 'whitetower.audit_events'::regclass;
  IF n < 7 THEN
    RAISE EXCEPTION 'CHECK FAILED: expected at least 7 monthly audit partitions, found %', n;
  END IF;
  RAISE NOTICE 'ok: % monthly audit partitions', n;
END
$$;

-- 6. Versions of the governance state come only from the version counter,
-- and each record carries its transaction's (plan P1-07.1). The checks of
-- section 4 on governance_state still fail on their CHECK constraints: those
-- answer before the version check.
SET ROLE wt_app;
SELECT pg_temp.must_fail('runtime role draws a version from the sequence',
  $$SELECT nextval('whitetower.governance_state_version_seq')$$, '42501');
SELECT pg_temp.must_fail('runtime role moves the version counter itself',
  $$UPDATE whitetower.governance_head SET version = version + 1$$, '42501');
SELECT pg_temp.must_fail('an agent''s state at a version its transaction did not take',
  $$INSERT INTO whitetower.governance_state (agent_id, lifecycle_state, lease_ttl_seconds, state_version)
    VALUES ('00000000-0000-7000-8000-000000000020', 'draft', 30, -1)$$, '23000');
INSERT INTO whitetower.governance_state (agent_id, lifecycle_state, lease_ttl_seconds, state_version)
  VALUES ('00000000-0000-7000-8000-000000000020', 'draft', 30, whitetower.next_governance_version());
SELECT pg_temp.must_fail('an agent''s state changed to a version its transaction did not take',
  $$UPDATE whitetower.governance_state SET lifecycle_state = 'proposed', state_version = -1$$, '23000');
SELECT pg_temp.must_fail('the fleet''s state changed without a new version',
  $$UPDATE whitetower.fleet_state SET updated_at = now()$$, '23000');
SELECT pg_temp.must_fail('a halt at a version its transaction did not take',
  $$INSERT INTO whitetower.halts (id, scope, reason, issued_by_type, state_version)
    VALUES (gen_random_uuid(), 'fleet', 'a drill', 'system', -1)$$, '23000');
SELECT pg_temp.must_fail('a lifecycle transition at a version its transaction did not take',
  $$INSERT INTO whitetower.lifecycle_transitions (id, agent_id, action, to_state, actor_type, state_version)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000020', 'create', 'draft', 'system', -1)$$, '23000');
RESET ROLE;

-- 7. Machine credentials hold one public key of the kinds the core accepts,
-- named by its thumbprint, with an environment; they keep their key, and a
-- revocation is final (plan P1-05).
SET ROLE wt_app;
INSERT INTO whitetower.machine_credentials (id, agent_id, key_id, public_jwk, algorithm, thumbprint, environment, created_by)
  VALUES ('00000000-0000-7000-8000-000000000060', '00000000-0000-7000-8000-000000000020',
          'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k',
          '{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}', 'EdDSA',
          'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k', 'production', '00000000-0000-7000-8000-000000000001');
SELECT pg_temp.must_fail('a symmetric key stored as a credential',
  $$INSERT INTO whitetower.machine_credentials (id, agent_id, key_id, public_jwk, algorithm, thumbprint, environment, created_by)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000020', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
            '{"kty":"OKP","crv":"Ed25519","x":"abc","k":"secret"}', 'EdDSA', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
            'production', '00000000-0000-7000-8000-000000000001')$$, '23514');
SELECT pg_temp.must_fail('an RSA key stored as an EdDSA credential',
  $$INSERT INTO whitetower.machine_credentials (id, agent_id, key_id, public_jwk, algorithm, thumbprint, environment, created_by)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000020', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
            '{"kty":"RSA","n":"abc","e":"AQAB"}', 'EdDSA', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
            'production', '00000000-0000-7000-8000-000000000001')$$, '23514');
SELECT pg_temp.must_fail('a credential whose kid is not its thumbprint',
  $$INSERT INTO whitetower.machine_credentials (id, agent_id, key_id, public_jwk, algorithm, thumbprint, environment, created_by)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000020', 'my-key',
            '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}', 'ES256', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
            'production', '00000000-0000-7000-8000-000000000001')$$, '23514');
SELECT pg_temp.must_fail('a module credential without an environment',
  $$INSERT INTO whitetower.machine_credentials (id, module_id, key_id, public_jwk, algorithm, thumbprint, created_by)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000050', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
            '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}', 'ES256', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
            '00000000-0000-7000-8000-000000000003')$$, '23502');
SELECT pg_temp.must_fail('a revocation without its reason',
  $$UPDATE whitetower.machine_credentials SET status = 'revoked', revoked_at = now()
    WHERE id = '00000000-0000-7000-8000-000000000060'$$, '23514');
SELECT pg_temp.must_fail('a credential given another key',
  $$UPDATE whitetower.machine_credentials SET public_jwk = '{"kty":"OKP","crv":"Ed25519","x":"other"}'
    WHERE id = '00000000-0000-7000-8000-000000000060'$$, '42501');
SELECT pg_temp.must_fail('a credential moved to another environment',
  $$UPDATE whitetower.machine_credentials SET environment = 'non_production'
    WHERE id = '00000000-0000-7000-8000-000000000060'$$, '42501');
UPDATE whitetower.machine_credentials SET status = 'revoked', revoked_at = now(), revocation_reason = 'revoked',
  revoked_by = '00000000-0000-7000-8000-000000000003' WHERE id = '00000000-0000-7000-8000-000000000060';
SELECT pg_temp.must_fail('a revoked credential made active again',
  $$UPDATE whitetower.machine_credentials SET status = 'active', revoked_at = NULL, revocation_reason = NULL,
    revoked_by = NULL WHERE id = '00000000-0000-7000-8000-000000000060'$$, '42501');
SELECT pg_temp.must_fail('a revocation rewritten',
  $$UPDATE whitetower.machine_credentials SET revocation_reason = 'agent_retired'
    WHERE id = '00000000-0000-7000-8000-000000000060'$$, '42501');
SELECT pg_temp.must_fail('runtime role deletes a credential',
  $$DELETE FROM whitetower.machine_credentials$$, '42501');
RESET ROLE;
SELECT pg_temp.must_fail('owner deletes a credential',
  $$DELETE FROM whitetower.machine_credentials$$, '42501');

-- 8. Signing keys hold one public key, named by its thumbprint. A token key
-- signs with ES256, its times agree with its status, it moves forward only,
-- and a withdrawal is final; no signing key is deleted (plan P1-05).
SET ROLE wt_app;
INSERT INTO whitetower.signing_keys (key_id, purpose, algorithm, public_jwk, status, created_at, activated_at)
  VALUES ('cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s', 'token', 'ES256',
          '{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}',
          'active', '2026-12-10T09:00:00Z', '2026-12-10T09:00:00Z');
SELECT pg_temp.must_fail('a private key stored as a token key',
  $$INSERT INTO whitetower.signing_keys (key_id, purpose, algorithm, public_jwk, status, created_at)
    VALUES ('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'token', 'ES256',
            '{"kty":"EC","crv":"P-256","x":"abc","y":"def","d":"secret"}', 'next', now())$$, '23514');
SELECT pg_temp.must_fail('a symmetric key stored as a signing key',
  $$INSERT INTO whitetower.signing_keys (key_id, purpose, algorithm, public_jwk, status, created_at)
    VALUES ('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'checkpoint', 'EdDSA',
            '{"kty":"OKP","crv":"Ed25519","x":"abc","k":"secret"}', 'next', now())$$, '23514');
SELECT pg_temp.must_fail('a signing key whose kid is not a thumbprint',
  $$INSERT INTO whitetower.signing_keys (key_id, purpose, algorithm, public_jwk, status, created_at)
    VALUES ('my-key', 'checkpoint', 'EdDSA', '{"kty":"OKP","crv":"Ed25519","x":"abc"}', 'next', now())$$, '23514');
SELECT pg_temp.must_fail('an EdDSA token key',
  $$INSERT INTO whitetower.signing_keys (key_id, purpose, algorithm, public_jwk, status, created_at)
    VALUES ('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'token', 'EdDSA',
            '{"kty":"OKP","crv":"Ed25519","x":"abc"}', 'next', now())$$, '23514');
SELECT pg_temp.must_fail('a retired token key without its retirement',
  $$INSERT INTO whitetower.signing_keys (key_id, purpose, algorithm, public_jwk, status, created_at)
    VALUES ('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'token', 'ES256',
            '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}', 'retired', now())$$, '23514');
SELECT pg_temp.must_fail('a token key retired before it was activated',
  $$UPDATE whitetower.signing_keys SET status = 'retired', retired_at = '2026-12-10T08:00:00Z'
    WHERE key_id = 'cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s'$$, '23514');
SELECT pg_temp.must_fail('a checkpoint key withdrawn',
  $$INSERT INTO whitetower.signing_keys (key_id, purpose, algorithm, public_jwk, status, created_at, withdrawn_at, withdrawal_reason)
    VALUES ('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'checkpoint', 'EdDSA',
            '{"kty":"OKP","crv":"Ed25519","x":"abc"}', 'withdrawn', now(), now(), 'compromised')$$, '23514');
SELECT pg_temp.must_fail('a withdrawal without its reason',
  $$UPDATE whitetower.signing_keys SET status = 'withdrawn', withdrawn_at = '2026-12-10T10:00:00Z'
    WHERE key_id = 'cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s'$$, '23514');
SELECT pg_temp.must_fail('a token key given another key',
  $$UPDATE whitetower.signing_keys SET public_jwk = '{"kty":"EC","crv":"P-256","x":"other","y":"other"}'
    WHERE key_id = 'cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s'$$, '42501');
SELECT pg_temp.must_fail('an active token key moved back to next',
  $$UPDATE whitetower.signing_keys SET status = 'next', activated_at = NULL
    WHERE key_id = 'cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s'$$, '42501');
SELECT pg_temp.must_fail('a token key''s activation rewritten',
  $$UPDATE whitetower.signing_keys SET activated_at = '2026-12-10T09:30:00Z'
    WHERE key_id = 'cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s'$$, '42501');
UPDATE whitetower.signing_keys SET status = 'withdrawn', withdrawn_at = '2026-12-10T10:00:00Z',
  withdrawal_reason = 'compromised' WHERE key_id = 'cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s';
SELECT pg_temp.must_fail('a withdrawn token key made active again',
  $$UPDATE whitetower.signing_keys SET status = 'active', withdrawn_at = NULL, withdrawal_reason = NULL
    WHERE key_id = 'cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s'$$, '42501');
SELECT pg_temp.must_fail('a withdrawal rewritten',
  $$UPDATE whitetower.signing_keys SET withdrawal_reason = 'published_in_error'
    WHERE key_id = 'cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s'$$, '42501');
SELECT pg_temp.must_fail('runtime role deletes a signing key',
  $$DELETE FROM whitetower.signing_keys$$, '42501');
RESET ROLE;
SELECT pg_temp.must_fail('owner deletes a signing key',
  $$DELETE FROM whitetower.signing_keys$$, '42501');

-- 9. A module keeps its name, identity and agents, is approved once and
-- revoked for good; a manifest keeps its content and its hash, comes once
-- per module, is decided once and retired once, and a revoked module takes
-- none; neither is deleted (plan P1-07.1).
SET ROLE wt_app;
SELECT pg_temp.must_fail('a module registered approved',
  $$INSERT INTO whitetower.modules (id, slug, identity, agents, status, registered_by, registered_at, updated_at,
      approved_by, approved_at)
    VALUES (gen_random_uuid(), 'pre-approved', 'module', 'all', 'approved', '00000000-0000-7000-8000-000000000003',
            now(), now(), '00000000-0000-7000-8000-000000000003', now())$$, '42501');
SELECT pg_temp.must_fail('a module that runs as its agent and serves others',
  $$INSERT INTO whitetower.modules (id, slug, identity, agents, registered_by, registered_at, updated_at)
    VALUES (gen_random_uuid(), 'embedded-ep', 'agent', 'all', '00000000-0000-7000-8000-000000000003', now(), now())$$,
  '23514');
SELECT pg_temp.must_fail('a module renamed',
  $$UPDATE whitetower.modules SET slug = 'k8s-renamed' WHERE id = '00000000-0000-7000-8000-000000000050'$$, '42501');
SELECT pg_temp.must_fail('a module approved without its approver',
  $$UPDATE whitetower.modules SET status = 'approved' WHERE id = '00000000-0000-7000-8000-000000000050'$$, '23514');
INSERT INTO whitetower.module_manifests (id, module_id, sha256, canonical, module_version, vendor, capabilities,
                                         contract_versions, emits, status, uploaded_by, uploaded_at)
  VALUES ('00000000-0000-7000-8000-000000000052', '00000000-0000-7000-8000-000000000050',
          sha256(convert_to('{"v":1}', 'UTF8')), convert_to('{"v":1}', 'UTF8'), '0.1.0', 'White Tower',
          '{runtime-control}', '{v1alpha1}', '{whitetower.lease.expired.v1}', 'pending',
          '00000000-0000-7000-8000-000000000003', now());
SELECT pg_temp.must_fail('a manifest whose hash is not its text''s',
  $$INSERT INTO whitetower.module_manifests (id, module_id, sha256, canonical, module_version, vendor, capabilities,
      contract_versions, emits, status, uploaded_by, uploaded_at)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000050', sha256(convert_to('{"v":2}', 'UTF8')),
            convert_to('{"v":3}', 'UTF8'), '0.2.0', 'White Tower', '{runtime-control}', '{v1alpha1}', '{}', 'pending',
            '00000000-0000-7000-8000-000000000003', now())$$, '23514');
SELECT pg_temp.must_fail('a manifest uploaded twice to a module',
  $$INSERT INTO whitetower.module_manifests (id, module_id, sha256, canonical, module_version, vendor, capabilities,
      contract_versions, emits, status, uploaded_by, uploaded_at)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000050', sha256(convert_to('{"v":1}', 'UTF8')),
            convert_to('{"v":1}', 'UTF8'), '0.1.0', 'White Tower', '{runtime-control}', '{v1alpha1}', '{}', 'pending',
            '00000000-0000-7000-8000-000000000003', now())$$, '23505');
SELECT pg_temp.must_fail('a manifest of a reserved capability',
  $$INSERT INTO whitetower.module_manifests (id, module_id, sha256, canonical, module_version, vendor, capabilities,
      contract_versions, emits, status, uploaded_by, uploaded_at)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000050', sha256(convert_to('{"v":4}', 'UTF8')),
            convert_to('{"v":4}', 'UTF8'), '0.4.0', 'White Tower', '{mcp-gateway}', '{v1alpha1}', '{}', 'pending',
            '00000000-0000-7000-8000-000000000003', now())$$, '23514');
SELECT pg_temp.must_fail('a manifest uploaded approved',
  $$INSERT INTO whitetower.module_manifests (id, module_id, sha256, canonical, module_version, vendor, capabilities,
      contract_versions, emits, status, uploaded_by, uploaded_at, decided_by, decided_at)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000050', sha256(convert_to('{"v":5}', 'UTF8')),
            convert_to('{"v":5}', 'UTF8'), '0.5.0', 'White Tower', '{runtime-control}', '{v1alpha1}', '{}', 'approved',
            '00000000-0000-7000-8000-000000000003', now(), '00000000-0000-7000-8000-000000000003', now())$$, '42501');
SELECT pg_temp.must_fail('a manifest given another text',
  $$UPDATE whitetower.module_manifests SET canonical = convert_to('{"v":9}', 'UTF8'), sha256 = sha256(convert_to('{"v":9}', 'UTF8'))
    WHERE id = '00000000-0000-7000-8000-000000000052'$$, '42501');
SELECT pg_temp.must_fail('a pending manifest retired',
  $$UPDATE whitetower.module_manifests SET status = 'retired', retired_by = '00000000-0000-7000-8000-000000000003',
      retired_at = now() WHERE id = '00000000-0000-7000-8000-000000000052'$$, '42501');
UPDATE whitetower.module_manifests SET status = 'approved', decided_by = '00000000-0000-7000-8000-000000000003',
  decided_at = now() WHERE id = '00000000-0000-7000-8000-000000000052';
UPDATE whitetower.modules SET status = 'approved', approved_by = '00000000-0000-7000-8000-000000000003',
  approved_at = now() WHERE id = '00000000-0000-7000-8000-000000000050';
SELECT pg_temp.must_fail('an approved manifest declined',
  $$UPDATE whitetower.module_manifests SET status = 'declined' WHERE id = '00000000-0000-7000-8000-000000000052'$$,
  '42501');
SELECT pg_temp.must_fail('a manifest''s decision rewritten',
  $$UPDATE whitetower.module_manifests SET decided_by = '00000000-0000-7000-8000-000000000001'
    WHERE id = '00000000-0000-7000-8000-000000000052'$$, '42501');
SELECT pg_temp.must_fail('a module''s approval rewritten',
  $$UPDATE whitetower.modules SET approved_by = '00000000-0000-7000-8000-000000000001'
    WHERE id = '00000000-0000-7000-8000-000000000050'$$, '42501');
SELECT pg_temp.must_fail('an approved module made pending',
  $$UPDATE whitetower.modules SET status = 'pending', approved_by = NULL, approved_at = NULL
    WHERE id = '00000000-0000-7000-8000-000000000050'$$, '42501');
SELECT pg_temp.must_fail('an agent''s credential revoked by a module''s revocation',
  $$INSERT INTO whitetower.machine_credentials (id, agent_id, key_id, public_jwk, algorithm, thumbprint, environment,
      status, created_by, revoked_at, revoked_by, revocation_reason)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000020', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
            '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}', 'ES256', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
            'production', 'revoked', '00000000-0000-7000-8000-000000000003', now(),
            '00000000-0000-7000-8000-000000000003', 'module_revoked')$$, '23514');
UPDATE whitetower.module_manifests SET status = 'retired', retired_by = '00000000-0000-7000-8000-000000000003',
  retired_at = now() WHERE id = '00000000-0000-7000-8000-000000000052';
UPDATE whitetower.modules SET status = 'revoked', revoked_by = '00000000-0000-7000-8000-000000000003',
  revoked_at = now() WHERE id = '00000000-0000-7000-8000-000000000050';
SELECT pg_temp.must_fail('a revoked module approved again',
  $$UPDATE whitetower.modules SET status = 'approved', revoked_by = NULL, revoked_at = NULL
    WHERE id = '00000000-0000-7000-8000-000000000050'$$, '42501');
SELECT pg_temp.must_fail('a manifest uploaded to a revoked module',
  $$INSERT INTO whitetower.module_manifests (id, module_id, sha256, canonical, module_version, vendor, capabilities,
      contract_versions, emits, status, uploaded_by, uploaded_at)
    VALUES (gen_random_uuid(), '00000000-0000-7000-8000-000000000050', sha256(convert_to('{"v":6}', 'UTF8')),
            convert_to('{"v":6}', 'UTF8'), '0.6.0', 'White Tower', '{runtime-control}', '{v1alpha1}', '{}', 'pending',
            '00000000-0000-7000-8000-000000000003', now())$$, '42501');
SELECT pg_temp.must_fail('runtime role deletes a manifest',
  $$DELETE FROM whitetower.module_manifests$$, '42501');
SELECT pg_temp.must_fail('runtime role deletes a module',
  $$DELETE FROM whitetower.modules WHERE id = '00000000-0000-7000-8000-000000000050'$$, '42501');
RESET ROLE;
SELECT pg_temp.must_fail('owner deletes a manifest',
  $$DELETE FROM whitetower.module_manifests$$, '42501');

-- 10. A used client assertion names its client by a lowercase UUID, and its
-- jti in printable ASCII, at most 255 characters (plan P1-05).
SET ROLE wt_app;
INSERT INTO whitetower.used_assertions (client_id, jti, expires_at)
  VALUES ('00000000-0000-7000-8000-000000000020', 'a-jti', now());
SELECT pg_temp.must_fail('a used assertion of a client that is not a UUID',
  $$INSERT INTO whitetower.used_assertions (client_id, jti, expires_at) VALUES ('invoice-triage', 'b-jti', now())$$, '23514');
SELECT pg_temp.must_fail('a used assertion of a client in upper case',
  $$INSERT INTO whitetower.used_assertions (client_id, jti, expires_at)
    VALUES ('00000000-0000-7000-8000-00000000002A', 'b-jti', now())$$, '23514');
SELECT pg_temp.must_fail('a used assertion with an empty jti',
  $$INSERT INTO whitetower.used_assertions (client_id, jti, expires_at)
    VALUES ('00000000-0000-7000-8000-000000000020', '', now())$$, '23514');
SELECT pg_temp.must_fail('a used assertion whose jti holds a space',
  $$INSERT INTO whitetower.used_assertions (client_id, jti, expires_at)
    VALUES ('00000000-0000-7000-8000-000000000020', 'a jti', now())$$, '23514');
SELECT pg_temp.must_fail('a used assertion whose jti is too long',
  $$INSERT INTO whitetower.used_assertions (client_id, jti, expires_at)
    VALUES ('00000000-0000-7000-8000-000000000020', repeat('j', 256), now())$$, '23514');
RESET ROLE;

\echo 'All schema checks passed.'
