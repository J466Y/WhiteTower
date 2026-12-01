-- Agents' tooling (plan P1-16, step 3) ---------------------------------------

-- name: AgentLifecycle :one
-- The lifecycle state of an agent, which tells whether anything may be
-- enabled for it.
SELECT lifecycle_state FROM whitetower.agents WHERE id = $1;

-- name: ApprovedToolsOfServer :many
-- The approved tools of an MCP server, in the order of their IDs.
SELECT * FROM whitetower.catalog_tools WHERE server_id = $1 AND status = 'approved' ORDER BY id;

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
-- Adds an item to the inbox of everyone who holds a role (P1-04, step 10).
INSERT INTO whitetower.inbox_items (id, role, kind, subject_type, subject_id, created_at)
VALUES (sqlc.arg(id), sqlc.arg(role), sqlc.arg(kind), sqlc.arg(subject_type), sqlc.arg(subject_id), sqlc.arg(created_at));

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
-- each of these entries that has none open.
INSERT INTO whitetower.inbox_items (id, role, kind, subject_type, subject_id, created_at)
SELECT unnest(sqlc.arg(ids)::uuid[]), 'advisory', 'catalog_review', unnest(sqlc.arg(subject_types)::text[]),
  unnest(sqlc.arg(subject_ids)::uuid[]), sqlc.arg(created_at)::timestamptz
ON CONFLICT (subject_type, subject_id) WHERE kind = 'catalog_review' AND resolved_at IS NULL DO NOTHING;

-- name: SettleReviewItems :exec
-- Takes out of every inbox the open catalog_review items about these
-- entries of which nothing waits for review any more: neither the entry,
-- discovered and not declined, nor a reported definition or digest that
-- differs from the pinned one and that no reviewer approved or declined.
UPDATE whitetower.inbox_items i SET resolved_at = sqlc.arg(resolved_at)
WHERE i.kind = 'catalog_review' AND i.resolved_at IS NULL AND i.subject_id = ANY(sqlc.arg(ids)::uuid[])
  AND NOT EXISTS (
    SELECT FROM whitetower.catalog_servers s
    WHERE i.subject_type = 'catalog_server' AND s.id = i.subject_id AND s.status = 'discovered' AND s.declined_at IS NULL)
  AND NOT EXISTS (
    SELECT FROM whitetower.catalog_tools t
    WHERE i.subject_type = 'catalog_tool' AND t.id = i.subject_id
      AND ((t.status = 'discovered' AND t.declined_at IS NULL) OR EXISTS (
        SELECT FROM whitetower.catalog_reported_definitions d
        WHERE d.tool_id = t.id AND d.approved_at IS NULL AND d.declined_at IS NULL
          AND d.definition_sha256 IS DISTINCT FROM t.definition_sha256)))
  AND NOT EXISTS (
    SELECT FROM whitetower.catalog_models m
    WHERE i.subject_type = 'catalog_model' AND m.id = i.subject_id
      AND ((m.status = 'discovered' AND m.declined_at IS NULL) OR EXISTS (
        SELECT FROM whitetower.catalog_reported_digests d
        WHERE d.model_id = m.id AND d.approved_at IS NULL AND d.declined_at IS NULL AND d.digest IS DISTINCT FROM m.digest)));
