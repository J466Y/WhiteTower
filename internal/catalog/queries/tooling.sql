-- Agents' tooling (plan P1-16, step 3) ---------------------------------------

-- name: AgentLifecycle :one
-- The lifecycle state of an agent, which tells whether anything may be
-- enabled for it.
SELECT lifecycle_state FROM whitetower.agents WHERE id = $1;

-- name: ApprovedToolsOfServer :many
-- The approved tools of an MCP server that are not merged, in the order of
-- their IDs.
SELECT * FROM whitetower.catalog_tools WHERE server_id = $1 AND status = 'approved' AND merged_into IS NULL ORDER BY id;

-- name: EnabledFor :many
-- Which of these tools and models are enabled for the agent.
SELECT tool_id, model_id FROM whitetower.agent_tooling
WHERE agent_id = sqlc.arg(agent_id) AND disabled_at IS NULL
  AND (tool_id = ANY(sqlc.arg(tool_ids)::uuid[]) OR model_id = ANY(sqlc.arg(model_ids)::uuid[]));

-- name: DisabledSince :one
-- Whether one of these tools and models was disabled for the agent after
-- the time given: a request made before then enables none of them.
SELECT EXISTS (
  SELECT FROM whitetower.agent_tooling
  WHERE agent_id = sqlc.arg(agent_id) AND disabled_at > sqlc.arg(since)::timestamptz
    AND (tool_id = ANY(sqlc.arg(tool_ids)::uuid[]) OR model_id = ANY(sqlc.arg(model_ids)::uuid[]))
);

-- name: InsertToolingRequest :exec
-- A pending request: only its decision changes it.
INSERT INTO whitetower.tooling_requests (id, agent_id, server_id, tool_id, model_id, reason, requested_by, requested_at, status)
VALUES (sqlc.arg(id), sqlc.arg(agent_id), sqlc.narg(server_id), sqlc.narg(tool_id), sqlc.narg(model_id), sqlc.arg(reason),
  sqlc.arg(requested_by), sqlc.arg(requested_at), 'pending');

-- name: InsertRequestTools :exec
-- The approved tools of the server that a request names, as they are when it
-- is made.
INSERT INTO whitetower.tooling_request_tools (request_id, tool_id)
SELECT sqlc.arg(request_id)::uuid, unnest(sqlc.arg(tool_ids)::uuid[]);

-- name: ToolingRequestForDecision :one
SELECT * FROM whitetower.tooling_requests WHERE id = $1;

-- name: LockToolingRequest :one
-- Locks a request FOR NO KEY UPDATE, so that two decisions on it happen one
-- after the other, and the second sees the first.
SELECT * FROM whitetower.tooling_requests WHERE id = $1 FOR NO KEY UPDATE;

-- name: RequestTools :many
-- The tools that a request for an MCP server recorded.
SELECT tool_id FROM whitetower.tooling_request_tools WHERE request_id = $1 ORDER BY tool_id;

-- name: DecideToolingRequest :exec
UPDATE whitetower.tooling_requests
SET status = sqlc.arg(status), decided_by = sqlc.arg(decided_by)::uuid, decided_at = sqlc.arg(decided_at)::timestamptz,
  comment = sqlc.narg(comment)
WHERE id = sqlc.arg(id);

-- name: EnableTools :many
-- Enables tools for the agent from an approved request, and returns those it
-- enabled: one enabled already is left as it is.
INSERT INTO whitetower.agent_tooling (id, agent_id, tool_id, request_id, enabled_at)
SELECT unnest(sqlc.arg(ids)::uuid[]), sqlc.arg(agent_id)::uuid, unnest(sqlc.arg(tool_ids)::uuid[]),
  sqlc.arg(request_id)::uuid, sqlc.arg(enabled_at)::timestamptz
ON CONFLICT (agent_id, tool_id, model_id) WHERE disabled_at IS NULL DO NOTHING
RETURNING tool_id;

-- name: EnableModel :execrows
-- Enables a model for the agent from an approved request, unless it is
-- enabled already.
INSERT INTO whitetower.agent_tooling (id, agent_id, model_id, request_id, enabled_at)
VALUES (sqlc.arg(id), sqlc.arg(agent_id), sqlc.arg(model_id), sqlc.arg(request_id), sqlc.arg(enabled_at))
ON CONFLICT (agent_id, tool_id, model_id) WHERE disabled_at IS NULL DO NOTHING;

-- name: ListToolingRequests :many
-- A page of an agent's requests, newest first, that match the filters; with
-- id, the request with this ID.
SELECT r.id, r.agent_id, r.server_id, r.tool_id, r.model_id, coalesce(s.key, t.key, m.key)::text AS entry_key,
  r.reason, r.requested_by, rp.display_name AS requester_name, rp.status AS requester_status, r.requested_at, r.status,
  r.decided_by, dp.display_name AS decider_name, dp.status AS decider_status, r.decided_at, r.comment
FROM whitetower.tooling_requests r
JOIN whitetower.principals rp ON rp.id = r.requested_by
LEFT JOIN whitetower.principals dp ON dp.id = r.decided_by
LEFT JOIN whitetower.catalog_servers s ON s.id = r.server_id
LEFT JOIN whitetower.catalog_tools t ON t.id = r.tool_id
LEFT JOIN whitetower.catalog_models m ON m.id = r.model_id
WHERE r.agent_id = sqlc.arg(agent_id)
  AND (sqlc.narg(id)::uuid IS NULL OR r.id = sqlc.narg(id)::uuid)
  AND (sqlc.narg(statuses)::text[] IS NULL OR r.status = ANY(sqlc.narg(statuses)::text[]))
  AND (sqlc.narg(before)::uuid IS NULL OR r.id < sqlc.narg(before)::uuid)
ORDER BY r.id DESC
LIMIT sqlc.arg(page_limit);

-- name: EnabledByRequests :many
-- What these requests enabled, by request and key.
SELECT a.request_id, a.tool_id, a.model_id, coalesce(t.key, m.key)::text AS key
FROM whitetower.agent_tooling a
LEFT JOIN whitetower.catalog_tools t ON t.id = a.tool_id
LEFT JOIN whitetower.catalog_models m ON m.id = a.model_id
WHERE a.request_id = ANY(sqlc.arg(request_ids)::uuid[])
ORDER BY a.request_id, coalesce(t.key, m.key), a.id;

-- The inbox ----------------------------------------------------------------------

-- name: AddInboxItem :exec
-- Adds an item about an agent to the inbox of everyone who holds a role
-- (P1-04, step 10).
INSERT INTO whitetower.inbox_items (id, role, kind, subject_type, subject_id, agent_id, created_at)
VALUES (sqlc.arg(id), sqlc.arg(role), sqlc.arg(kind), sqlc.arg(subject_type), sqlc.arg(subject_id),
  sqlc.arg(agent_id)::uuid, sqlc.arg(created_at));

-- name: ResolveInboxItems :exec
-- Takes the open items of one kind about a subject out of every inbox.
UPDATE whitetower.inbox_items SET resolved_at = sqlc.arg(resolved_at)
WHERE kind = sqlc.arg(kind) AND subject_type = sqlc.arg(subject_type) AND subject_id = sqlc.arg(subject_id)
  AND resolved_at IS NULL;

-- Disables -----------------------------------------------------------------------

-- name: LockEnabledTooling :many
-- Locks the agent's enabled rows of these tools, of the tools of these
-- servers and of these models, FOR NO KEY UPDATE in the order of their IDs,
-- so that two disables never wait for each other in a cycle.
SELECT a.id, a.tool_id, a.model_id FROM whitetower.agent_tooling a
LEFT JOIN whitetower.catalog_tools t ON t.id = a.tool_id
WHERE a.agent_id = sqlc.arg(agent_id) AND a.disabled_at IS NULL
  AND (a.tool_id = ANY(sqlc.arg(tool_ids)::uuid[]) OR t.server_id = ANY(sqlc.arg(server_ids)::uuid[])
    OR a.model_id = ANY(sqlc.arg(model_ids)::uuid[]))
ORDER BY a.id
FOR NO KEY UPDATE OF a;

-- name: DisableTooling :exec
-- Disables enabled rows, with who disabled them, when and why.
UPDATE whitetower.agent_tooling
SET disabled_by = sqlc.arg(disabled_by)::uuid, disabled_at = sqlc.arg(disabled_at)::timestamptz,
  disable_reason = sqlc.arg(reason)::text
WHERE id = ANY(sqlc.arg(ids)::uuid[]) AND disabled_at IS NULL;

-- The catalog's review in the inbox ------------------------------------------------

-- name: AddReviewItems :exec
-- Puts an item of kind catalog_review in the advisory committee's inbox for
-- each of these entries that has none open, with the agent of an agent's own
-- tool.
INSERT INTO whitetower.inbox_items (id, role, kind, subject_type, subject_id, agent_id, created_at)
SELECT e.id, 'advisory', 'catalog_review', e.subject_type, e.subject_id,
  (SELECT t.agent_id FROM whitetower.catalog_tools t WHERE e.subject_type = 'catalog_tool' AND t.id = e.subject_id),
  sqlc.arg(created_at)::timestamptz
FROM (SELECT unnest(sqlc.arg(ids)::uuid[]) AS id, unnest(sqlc.arg(subject_types)::text[]) AS subject_type,
  unnest(sqlc.arg(subject_ids)::uuid[]) AS subject_id) e
ON CONFLICT (subject_type, subject_id) WHERE kind = 'catalog_review' AND resolved_at IS NULL DO NOTHING;

-- name: SettleReviewItems :exec
-- Takes out of every inbox the open catalog_review items about these
-- entries of which nothing waits for review any more: neither the entry,
-- discovered and not declined, nor a reported definition or digest that
-- differs from the pinned one and that no reviewer approved or declined.
-- Nothing of a merged entry waits.
UPDATE whitetower.inbox_items i SET resolved_at = sqlc.arg(resolved_at)
WHERE i.kind = 'catalog_review' AND i.resolved_at IS NULL AND i.subject_id = ANY(sqlc.arg(ids)::uuid[])
  AND NOT EXISTS (
    SELECT FROM whitetower.catalog_servers s
    WHERE i.subject_type = 'catalog_server' AND s.id = i.subject_id AND s.status = 'discovered' AND s.declined_at IS NULL
      AND s.merged_into IS NULL)
  AND NOT EXISTS (
    SELECT FROM whitetower.catalog_tools t
    WHERE i.subject_type = 'catalog_tool' AND t.id = i.subject_id AND t.merged_into IS NULL
      AND ((t.status = 'discovered' AND t.declined_at IS NULL) OR EXISTS (
        SELECT FROM whitetower.catalog_reported_definitions d
        WHERE d.tool_id = t.id AND d.approved_at IS NULL AND d.declined_at IS NULL
          AND d.definition_sha256 IS DISTINCT FROM t.definition_sha256)))
  AND NOT EXISTS (
    SELECT FROM whitetower.catalog_models m
    WHERE i.subject_type = 'catalog_model' AND m.id = i.subject_id AND m.merged_into IS NULL
      AND ((m.status = 'discovered' AND m.declined_at IS NULL) OR EXISTS (
        SELECT FROM whitetower.catalog_reported_digests d
        WHERE d.model_id = m.id AND d.approved_at IS NULL AND d.declined_at IS NULL AND d.digest IS DISTINCT FROM m.digest)));

-- When enabled tooling was last used (CAT-09) -------------------------------------

-- name: SettingValue :one
-- The value of a setting, as JSON (domain model, section 5).
SELECT value FROM whitetower.settings WHERE key = $1;

-- name: Setting :one
-- The value of a setting, as JSON, and its version.
SELECT value, version FROM whitetower.settings WHERE key = $1;

-- name: ShareSetting :one
-- The value of a setting and its version, read FOR SHARE: a change of the
-- setting waits for the transaction, which reads it only once any change
-- under way has committed (P1-17, step 5).
SELECT value, version FROM whitetower.settings WHERE key = $1 FOR SHARE;

-- name: UnusedTooling :many
-- The tools and models enabled for the agent, and not merged, that it has
-- used neither since the time given nor since they were enabled, by kind and
-- key.
SELECT (CASE WHEN a.tool_id IS NULL THEN 'model' ELSE 'tool' END)::text AS kind, coalesce(t.key, m.key)::text AS key,
  a.last_used_at
FROM whitetower.agent_tooling a
LEFT JOIN whitetower.catalog_tools t ON t.id = a.tool_id
LEFT JOIN whitetower.catalog_models m ON m.id = a.model_id
WHERE a.agent_id = sqlc.arg(agent_id) AND a.disabled_at IS NULL
  AND coalesce(t.merged_into, m.merged_into) IS NULL
  AND coalesce(a.last_used_at, a.enabled_at) < sqlc.arg(since)::timestamptz
ORDER BY 1, 2, a.id;

-- name: ReadUpTo :one
-- The position up to which a job has read the sequence it reads, -1 before
-- it read anything.
SELECT coalesce((SELECT read_up_to FROM whitetower.job_state WHERE name = $1), -1)::bigint;

-- name: SetReadUpTo :exec
-- Moves the position of a job forward, never back, should a replica that
-- lost the job's lock still run it.
INSERT INTO whitetower.job_state (name, read_up_to) VALUES (sqlc.arg(name), sqlc.arg(read_up_to))
ON CONFLICT (name) DO UPDATE SET read_up_to = greatest(whitetower.job_state.read_up_to, excluded.read_up_to);

-- name: LastLeafWithin :one
-- The last leaf of the audit log after one leaf index and at most another;
-- the first of them when there is none.
SELECT coalesce(max(leaf_index), sqlc.arg(after))::bigint FROM whitetower.audit_leaves
WHERE leaf_index > sqlc.arg(after) AND leaf_index <= sqlc.arg(up_to);

-- name: UsageEvents :many
-- The events that the leaves after one leaf index and up to another seal and
-- that may record a use of tooling: the allowed decisions on calls of tools
-- and models, and the calls that enforcement points saw executed, among them
-- the provider-run ones, with their agent and their canonical bytes.
SELECT e.id, e.type, e.subject_agent_id, e.canonical
FROM whitetower.audit_leaves l
JOIN whitetower.audit_events e ON e.ingested_at = l.ingested_at AND e.id = l.audit_id
WHERE l.leaf_index > sqlc.arg(after) AND l.leaf_index <= sqlc.arg(up_to)
  AND e.subject_agent_id IS NOT NULL AND e.action IN ('tool.invoke', 'model.invoke')
  AND ((e.type = 'whitetower.decision.made.v1' AND e.outcome = 'allow') OR e.type = 'whitetower.action.executed.v1')
ORDER BY l.leaf_index;

-- name: MarkToolingUsed :exec
-- Records that agents used the entries with these keys at the time given:
-- each agent's enabled row of each entry once, locked FOR NO KEY UPDATE in
-- the order of their IDs, so that the job and a disable never wait for each
-- other in a cycle. A row that a run marked at that time already is left as
-- it is.
WITH used AS (
  SELECT DISTINCT u.agent_id, u.kind, u.key
  FROM (SELECT unnest(sqlc.arg(agent_ids)::uuid[]) AS agent_id, unnest(sqlc.arg(kinds)::text[]) AS kind,
          unnest(sqlc.arg(keys)::text[]) AS key) AS u
), target AS (
  SELECT a.id FROM whitetower.agent_tooling a
  JOIN used ON used.agent_id = a.agent_id
  LEFT JOIN whitetower.catalog_tools t ON t.id = a.tool_id
  LEFT JOIN whitetower.catalog_models m ON m.id = a.model_id
  WHERE a.disabled_at IS NULL AND (a.last_used_at IS NULL OR a.last_used_at < sqlc.arg(used_at)::timestamptz)
    AND ((used.kind = 'tool' AND t.key = used.key) OR (used.kind = 'model' AND m.key = used.key))
  ORDER BY a.id
  FOR NO KEY UPDATE OF a
)
UPDATE whitetower.agent_tooling SET last_used_at = sqlc.arg(used_at)::timestamptz
WHERE id IN (SELECT id FROM target);

-- Declared tooling (CAT-08) ---------------------------------------------------------

-- name: GetDeclaration :one
-- The tooling declared for an agent, with who declared it last.
SELECT d.declaration, d.declared_by, p.display_name, p.status, d.declared_at, d.version
FROM whitetower.tooling_declarations d
JOIN whitetower.principals p ON p.id = d.declared_by
WHERE d.agent_id = $1;

-- name: LockDeclaration :one
-- Locks an agent's declaration FOR NO KEY UPDATE, so that two declarations
-- happen one after the other, and the second sees the first.
SELECT declaration, version FROM whitetower.tooling_declarations WHERE agent_id = $1 FOR NO KEY UPDATE;

-- name: InsertDeclaration :execrows
-- An agent's first declaration, unless a concurrent one made it first.
INSERT INTO whitetower.tooling_declarations (agent_id, declaration, declared_by, declared_at, version)
VALUES (sqlc.arg(agent_id), sqlc.arg(declaration), sqlc.arg(declared_by), sqlc.arg(declared_at), 1)
ON CONFLICT (agent_id) DO NOTHING;

-- name: UpdateDeclaration :exec
UPDATE whitetower.tooling_declarations
SET declaration = sqlc.arg(declaration), declared_by = sqlc.arg(declared_by), declared_at = sqlc.arg(declared_at),
  version = version + 1
WHERE agent_id = sqlc.arg(agent_id);

-- name: DeclaredEntries :many
-- The entries of the agent's current declaration, as its observations hold
-- them.
SELECT server_id, tool_id, model_id FROM whitetower.tooling_observations
WHERE agent_id = $1 AND declared_by IS NOT NULL AND ended_at IS NULL;

-- name: EndDeclaredObservations :exec
-- Marks as no longer declared what the agent's new declaration leaves out,
-- and what someone else declared before: a declaration replaces the one
-- before it, whoever made it.
UPDATE whitetower.tooling_observations SET ended_at = sqlc.arg(ended_at)
WHERE agent_id = sqlc.arg(agent_id) AND declared_by IS NOT NULL AND ended_at IS NULL
  AND NOT (declared_by = sqlc.arg(declared_by) AND coalesce(server_id, tool_id, model_id) = ANY(sqlc.arg(entry_ids)::uuid[]));

-- name: ObserveDeclared :exec
-- Records that the person declared these entries for the agent, in the
-- order given: an entry declared before by the same person is declared
-- again, and keeps when it was first.
INSERT INTO whitetower.tooling_observations (id, agent_id, server_id, tool_id, model_id, declared_by, first_seen_at, last_seen_at)
SELECT o.id, sqlc.arg(agent_id)::uuid, CASE WHEN o.kind = 'server' THEN o.entry END,
  CASE WHEN o.kind = 'tool' THEN o.entry END, CASE WHEN o.kind = 'model' THEN o.entry END,
  sqlc.arg(declared_by)::uuid, sqlc.arg(seen_at)::timestamptz, sqlc.arg(seen_at)::timestamptz
FROM (SELECT unnest(sqlc.arg(ids)::uuid[]) AS id, unnest(sqlc.arg(kinds)::text[]) AS kind,
        unnest(sqlc.arg(entry_ids)::uuid[]) AS entry) AS o
ON CONFLICT (agent_id, server_id, tool_id, model_id, instance_id, declared_by)
DO UPDATE SET last_seen_at = excluded.last_seen_at, ended_at = NULL;

-- name: ServerEntries :many
-- Servers by their IDs, with their keys and references.
SELECT id, key, reference FROM whitetower.catalog_servers WHERE id = ANY(sqlc.arg(ids)::uuid[]) ORDER BY key;

-- An agent's tooling (UI-10) -------------------------------------------------------

-- name: ListAgentTooling :many
-- A page of what is known of the agent's tooling, by kind (servers, tools,
-- models) and key: the tools and models enabled for it, the servers of
-- which one of its tools is, and what the latest report or declaration of a
-- source holds; with whether each is enabled and declared. Merged entries
-- are left out.
WITH entries AS (
  SELECT 1 AS rank, 'server' AS entry_type, o.server_id AS id FROM whitetower.tooling_observations o
  WHERE o.agent_id = sqlc.arg(agent_id) AND o.server_id IS NOT NULL AND o.ended_at IS NULL
  UNION
  SELECT 1, 'server', t.server_id FROM whitetower.agent_tooling a JOIN whitetower.catalog_tools t ON t.id = a.tool_id
  WHERE a.agent_id = sqlc.arg(agent_id) AND a.disabled_at IS NULL AND t.server_id IS NOT NULL
  UNION
  SELECT 2, 'tool', o.tool_id FROM whitetower.tooling_observations o
  WHERE o.agent_id = sqlc.arg(agent_id) AND o.tool_id IS NOT NULL AND o.ended_at IS NULL
  UNION
  SELECT 2, 'tool', a.tool_id FROM whitetower.agent_tooling a
  WHERE a.agent_id = sqlc.arg(agent_id) AND a.tool_id IS NOT NULL AND a.disabled_at IS NULL
  UNION
  SELECT 3, 'model', o.model_id FROM whitetower.tooling_observations o
  WHERE o.agent_id = sqlc.arg(agent_id) AND o.model_id IS NOT NULL AND o.ended_at IS NULL
  UNION
  SELECT 3, 'model', a.model_id FROM whitetower.agent_tooling a
  WHERE a.agent_id = sqlc.arg(agent_id) AND a.model_id IS NOT NULL AND a.disabled_at IS NULL
), described AS (
  SELECT e.rank, e.entry_type, e.id, coalesce(s.key, t.key, m.key) AS key, coalesce(s.status, t.status, m.status) AS status,
    coalesce(s.merged_into, t.merged_into, m.merged_into) AS merged_into, a.enabled_at, a.request_id, a.last_used_at,
    (a.id IS NOT NULL OR (e.entry_type = 'server' AND EXISTS (
      SELECT FROM whitetower.agent_tooling sa JOIN whitetower.catalog_tools st ON st.id = sa.tool_id
      WHERE sa.agent_id = sqlc.arg(agent_id) AND sa.disabled_at IS NULL AND st.server_id = e.id))) AS enabled,
    EXISTS (
      SELECT FROM whitetower.tooling_observations d
      WHERE d.agent_id = sqlc.arg(agent_id) AND d.declared_by IS NOT NULL AND d.ended_at IS NULL
        AND coalesce(d.server_id, d.tool_id, d.model_id) = e.id) AS declared
  FROM entries e
  LEFT JOIN whitetower.catalog_servers s ON e.entry_type = 'server' AND s.id = e.id
  LEFT JOIN whitetower.catalog_tools t ON e.entry_type = 'tool' AND t.id = e.id
  LEFT JOIN whitetower.catalog_models m ON e.entry_type = 'model' AND m.id = e.id
  LEFT JOIN whitetower.agent_tooling a ON a.agent_id = sqlc.arg(agent_id) AND a.disabled_at IS NULL
    AND (a.tool_id = e.id OR a.model_id = e.id)
)
SELECT d.rank::int AS rank, d.entry_type::text AS entry_type, d.id::uuid AS id, d.key::text AS key, d.status::text AS status,
  d.enabled_at, d.request_id, d.last_used_at, d.enabled::boolean AS enabled, d.declared::boolean AS declared
FROM described d
WHERE d.merged_into IS NULL
  AND (sqlc.narg(entry_type)::text IS NULL OR d.entry_type = sqlc.narg(entry_type)::text)
  AND (sqlc.narg(enabled)::boolean IS NULL OR d.enabled = sqlc.narg(enabled)::boolean)
  AND (sqlc.narg(after_rank)::int IS NULL
    OR (d.rank, d.key, d.id) > (sqlc.narg(after_rank)::int, sqlc.narg(after_key)::text, sqlc.narg(after_id)::uuid))
ORDER BY d.rank, d.key, d.id
LIMIT sqlc.arg(page_limit);

-- name: ObservationsOf :many
-- What each source holds of these entries for the agent, current or no
-- longer, oldest first.
SELECT coalesce(o.server_id, o.tool_id, o.model_id)::uuid AS entry_id, o.instance_id, o.declared_by,
  p.display_name AS declarer_name, p.status AS declarer_status, o.origin, o.definition_sha256, o.digest,
  o.first_seen_at, o.last_seen_at, (o.ended_at IS NULL)::boolean AS current
FROM whitetower.tooling_observations o
LEFT JOIN whitetower.principals p ON p.id = o.declared_by
WHERE o.agent_id = sqlc.arg(agent_id) AND coalesce(o.server_id, o.tool_id, o.model_id) = ANY(sqlc.arg(entry_ids)::uuid[])
ORDER BY o.first_seen_at, o.id;

-- The bound on what waits for review (DC-10) ------------------------------------------

-- name: CountPendingFrom :one
-- What waits for review that the agent's reports and declarations brought,
-- the same that DeclinePendingFrom declines: its discovered entries that no
-- reviewer declined, and the definitions and digests it reported that
-- differ from their entry's pinned one and that no reviewer approved or
-- declined. Nothing of a merged entry waits.
SELECT
  (SELECT count(*) FROM whitetower.catalog_servers s
   WHERE s.first_agent_id = sqlc.arg(agent_id) AND s.status = 'discovered' AND s.declined_at IS NULL
     AND s.merged_into IS NULL)::bigint AS servers,
  (SELECT count(*) FROM whitetower.catalog_tools t
   WHERE t.first_agent_id = sqlc.arg(agent_id) AND t.status = 'discovered' AND t.declined_at IS NULL
     AND t.merged_into IS NULL)::bigint AS tools,
  (SELECT count(*) FROM whitetower.catalog_models m
   WHERE m.first_agent_id = sqlc.arg(agent_id) AND m.status = 'discovered' AND m.declined_at IS NULL
     AND m.merged_into IS NULL)::bigint AS models,
  (SELECT count(*) FROM whitetower.catalog_reported_definitions d JOIN whitetower.catalog_tools t ON t.id = d.tool_id
   WHERE d.first_agent_id = sqlc.arg(agent_id) AND d.approved_at IS NULL AND d.declined_at IS NULL
     AND d.definition_sha256 IS DISTINCT FROM t.definition_sha256 AND t.merged_into IS NULL)::bigint AS definitions,
  (SELECT count(*) FROM whitetower.catalog_reported_digests d JOIN whitetower.catalog_models m ON m.id = d.model_id
   WHERE d.first_agent_id = sqlc.arg(agent_id) AND d.approved_at IS NULL AND d.declined_at IS NULL
     AND d.digest IS DISTINCT FROM m.digest AND m.merged_into IS NULL)::bigint AS digests;

-- name: LockAgentWrites :exec
-- Takes the transaction-level advisory lock that serializes, for one agent,
-- what writes its entries waiting for review and its observations: reports
-- and declarations. Its key is in the two-key form: a class of the
-- catalog's, and a hash of the agent's ID.
SELECT pg_advisory_xact_lock(sqlc.arg(class)::int, sqlc.arg(key)::int);

-- Observations from reports (plan P1-16, step 4) ------------------------------------

-- name: ReportedObservations :many
-- What the instance's latest report holds for the agent: its current
-- observations.
SELECT server_id, tool_id, model_id, origin, definition_sha256, digest, last_seen_at
FROM whitetower.tooling_observations
WHERE agent_id = sqlc.arg(agent_id) AND instance_id = sqlc.arg(instance_id) AND ended_at IS NULL;

-- name: ObserveReported :exec
-- Records that the instance reports these entries for the agent, in the
-- order given, with a tool's origin and definition and a model's digest, each
-- empty when it has none: an entry it reported before keeps when it was
-- first seen.
INSERT INTO whitetower.tooling_observations (
  id, agent_id, server_id, tool_id, model_id, instance_id, origin, definition_sha256, digest, first_seen_at, last_seen_at
)
SELECT o.id, sqlc.arg(agent_id)::uuid, CASE WHEN o.kind = 'server' THEN o.entry END,
  CASE WHEN o.kind = 'tool' THEN o.entry END, CASE WHEN o.kind = 'model' THEN o.entry END,
  sqlc.arg(instance_id)::uuid, NULLIF(o.origin, ''), NULLIF(o.definition, ''::bytea), NULLIF(o.digest, ''),
  sqlc.arg(seen_at)::timestamptz, sqlc.arg(seen_at)::timestamptz
FROM (SELECT unnest(sqlc.arg(ids)::uuid[]) AS id, unnest(sqlc.arg(kinds)::text[]) AS kind,
        unnest(sqlc.arg(entry_ids)::uuid[]) AS entry, unnest(sqlc.arg(origins)::text[]) AS origin,
        unnest(sqlc.arg(definitions)::bytea[]) AS definition, unnest(sqlc.arg(digests)::text[]) AS digest) AS o
ON CONFLICT (agent_id, server_id, tool_id, model_id, instance_id, declared_by)
DO UPDATE SET origin = excluded.origin, definition_sha256 = excluded.definition_sha256, digest = excluded.digest,
  last_seen_at = excluded.last_seen_at, ended_at = NULL;

-- name: EndReportedObservations :exec
-- Marks as no longer observed what the instance's new report for the agent
-- leaves out.
UPDATE whitetower.tooling_observations SET ended_at = sqlc.arg(ended_at)
WHERE agent_id = sqlc.arg(agent_id) AND instance_id = sqlc.arg(instance_id) AND ended_at IS NULL
  AND coalesce(server_id, tool_id, model_id) <> ALL(sqlc.arg(entry_ids)::uuid[]);

-- Merged entries --------------------------------------------------------------------

-- name: AnyMerged :one
-- Whether one of these tools or models is merged, or is a tool of a merged
-- server, whose tools the redaction job merges after it.
SELECT (EXISTS (
    SELECT FROM whitetower.catalog_tools t
    LEFT JOIN whitetower.catalog_servers s ON s.id = t.server_id
    WHERE t.id = ANY(sqlc.arg(tool_ids)::uuid[]) AND (t.merged_into IS NOT NULL OR s.merged_into IS NOT NULL))
  OR EXISTS (
    SELECT FROM whitetower.catalog_models m WHERE m.id = ANY(sqlc.arg(model_ids)::uuid[]) AND m.merged_into IS NOT NULL))::boolean;
