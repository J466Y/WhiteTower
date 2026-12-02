-- What tooling reports bring --------------------------------------------------

-- name: ServersByReference :many
-- The servers that are not merged with these references.
SELECT id, key, reference FROM whitetower.catalog_servers
WHERE reference = ANY(sqlc.arg(refs)::text[]) AND merged_into IS NULL;

-- name: ServerKeysFrom :many
-- The servers' keys that start with a prefix, which holds no wildcard of
-- LIKE: a slug's letters, digits and hyphens. Merged servers keep theirs.
SELECT key FROM whitetower.catalog_servers WHERE key LIKE sqlc.arg(prefix)::text || '%';

-- name: InsertServer :execrows
-- A discovered server, unless the catalog has its reference or its key
-- already. It names no status: a report never approves anything.
INSERT INTO whitetower.catalog_servers (
  id, key, reference, transport, announced_name, announced_version, display_form, flags,
  first_agent_id, first_seen_at, last_seen_at
) VALUES (
  sqlc.arg(id), sqlc.arg(key), sqlc.arg(reference), sqlc.arg(transport), sqlc.narg(announced_name),
  sqlc.narg(announced_version), sqlc.narg(display_form), sqlc.arg(flags), sqlc.arg(first_agent_id),
  sqlc.arg(seen_at), sqlc.arg(seen_at)
) ON CONFLICT DO NOTHING;

-- name: SeeServers :exec
-- Moves the servers' last seen time, kept to the minute so that the servers
-- that many agents report are not written on every report. It locks them in
-- the order of their IDs, as decisions and the redaction job do, so that none
-- of them waits for another in a cycle.
UPDATE whitetower.catalog_servers s SET last_seen_at = sqlc.arg(seen_at)
FROM (
  SELECT c.id FROM whitetower.catalog_servers c
  WHERE c.id = ANY(sqlc.arg(ids)::uuid[]) AND c.last_seen_at < sqlc.arg(stale_before)
  ORDER BY c.id FOR NO KEY UPDATE
) l
WHERE s.id = l.id;

-- name: ReportedTools :many
-- The tools that are not merged that a report may name: those of its
-- servers, the agent's own and the built-in ones, by name, provider and type.
-- The caller keeps those it names.
SELECT id, key, kind, name, server_id, agent_id, provider, type, status, definition_sha256
FROM whitetower.catalog_tools
WHERE merged_into IS NULL
  AND ((server_id = ANY(sqlc.arg(server_ids)::uuid[]) AND name = ANY(sqlc.arg(server_tool_names)::text[]))
    OR (agent_id = sqlc.arg(agent_id) AND name = ANY(sqlc.arg(agent_tool_names)::text[]))
    OR (kind = 'builtin' AND provider = ANY(sqlc.arg(providers)::text[]) AND type = ANY(sqlc.arg(types)::text[])));

-- name: InsertTool :execrows
-- A discovered tool, unless the catalog has it or its key already. It names
-- no status and pins no definition.
INSERT INTO whitetower.catalog_tools (
  id, key, kind, name, server_id, agent_id, provider, type, first_agent_id, first_seen_at, last_seen_at
) VALUES (
  sqlc.arg(id), sqlc.arg(key), sqlc.arg(kind), sqlc.arg(name), sqlc.narg(server_id), sqlc.narg(agent_id),
  sqlc.narg(provider), sqlc.narg(type), sqlc.arg(first_agent_id), sqlc.arg(seen_at), sqlc.arg(seen_at)
) ON CONFLICT DO NOTHING;

-- name: InsertTools :many
-- Discovered tools, in the order given, except those that the catalog has, or
-- whose keys it has, already; it returns the IDs of those it added. They name
-- no status and pin no definition. A tool of no server has the nil UUID as
-- its server, and likewise for an agent; a tool that is not built-in has an
-- empty provider and type.
INSERT INTO whitetower.catalog_tools (
  id, key, kind, name, server_id, agent_id, provider, type, first_agent_id, first_seen_at, last_seen_at
)
SELECT t.id, t.key, t.kind, t.name, NULLIF(t.server_id, '00000000-0000-0000-0000-000000000000'::uuid),
  NULLIF(t.agent_id, '00000000-0000-0000-0000-000000000000'::uuid), NULLIF(t.provider, ''), NULLIF(t.type, ''),
  t.first_agent_id, sqlc.arg(seen_at)::timestamptz, sqlc.arg(seen_at)::timestamptz
FROM (
  SELECT unnest(sqlc.arg(ids)::uuid[]) AS id, unnest(sqlc.arg(keys)::text[]) AS key, unnest(sqlc.arg(kinds)::text[]) AS kind,
    unnest(sqlc.arg(names)::text[]) AS name, unnest(sqlc.arg(server_ids)::uuid[]) AS server_id,
    unnest(sqlc.arg(agent_ids)::uuid[]) AS agent_id, unnest(sqlc.arg(providers)::text[]) AS provider,
    unnest(sqlc.arg(types)::text[]) AS type, unnest(sqlc.arg(first_agent_ids)::uuid[]) AS first_agent_id
) t
ON CONFLICT DO NOTHING
RETURNING id;

-- name: SeeTools :exec
UPDATE whitetower.catalog_tools t SET last_seen_at = sqlc.arg(seen_at)
FROM (
  SELECT c.id FROM whitetower.catalog_tools c
  WHERE c.id = ANY(sqlc.arg(ids)::uuid[]) AND c.last_seen_at < sqlc.arg(stale_before)
  ORDER BY c.id FOR NO KEY UPDATE
) l
WHERE t.id = l.id;

-- name: RecordReportedDefinitions :many
-- Records the definitions that a report names for its tools, and returns
-- those that the catalog did not have for their tool.
INSERT INTO whitetower.catalog_reported_definitions (tool_id, definition_sha256, first_agent_id, first_seen_at)
SELECT unnest(sqlc.arg(tool_ids)::uuid[]), unnest(sqlc.arg(hashes)::bytea[]), sqlc.arg(first_agent_id)::uuid,
  sqlc.arg(seen_at)::timestamptz
ON CONFLICT DO NOTHING
RETURNING tool_id, definition_sha256;

-- name: ExistingDefinitions :many
-- Which of these definitions of these tools reports brought already.
SELECT d.tool_id, d.definition_sha256 FROM whitetower.catalog_reported_definitions d
JOIN (SELECT unnest(sqlc.arg(tool_ids)::uuid[]) AS tool_id, unnest(sqlc.arg(hashes)::bytea[]) AS definition_sha256) a
  ON a.tool_id = d.tool_id AND a.definition_sha256 = d.definition_sha256;

-- name: MissingDefinitions :many
-- The definitions, among these of these tools, that reports brought and that
-- the core does not store yet: those that a report's response asks for.
SELECT DISTINCT d.definition_sha256 FROM whitetower.catalog_reported_definitions d
JOIN (SELECT unnest(sqlc.arg(tool_ids)::uuid[]) AS tool_id, unnest(sqlc.arg(hashes)::bytea[]) AS definition_sha256) a
  ON a.tool_id = d.tool_id AND a.definition_sha256 = d.definition_sha256
WHERE NOT EXISTS (SELECT FROM whitetower.catalog_tool_definitions s WHERE s.definition_sha256 = d.definition_sha256)
ORDER BY d.definition_sha256;

-- name: ReportedModels :many
-- The models that are not merged with these endpoints and names. The caller
-- keeps those whose provider, endpoint and name a report names together.
SELECT id, key, provider, endpoint, name, status, digest
FROM whitetower.catalog_models
WHERE endpoint = ANY(sqlc.arg(endpoints)::text[]) AND name = ANY(sqlc.arg(names)::text[]) AND merged_into IS NULL;

-- name: ModelKeysFrom :many
-- The models' keys that start with a prefix, which holds no wildcard of
-- LIKE: letters, digits, hyphens, dots and one slash. Merged models keep
-- theirs.
SELECT key FROM whitetower.catalog_models WHERE key LIKE sqlc.arg(prefix)::text || '%';

-- name: InsertModel :execrows
-- A discovered model, unless the catalog has it or its key already. It names
-- no status and pins no digest.
INSERT INTO whitetower.catalog_models (
  id, key, provider, endpoint, name, flags, first_agent_id, first_seen_at, last_seen_at
) VALUES (
  sqlc.arg(id), sqlc.arg(key), sqlc.arg(provider), sqlc.arg(endpoint), sqlc.arg(name), sqlc.arg(flags),
  sqlc.arg(first_agent_id), sqlc.arg(seen_at), sqlc.arg(seen_at)
) ON CONFLICT DO NOTHING;

-- name: SeeModels :exec
UPDATE whitetower.catalog_models m SET last_seen_at = sqlc.arg(seen_at)
FROM (
  SELECT c.id FROM whitetower.catalog_models c
  WHERE c.id = ANY(sqlc.arg(ids)::uuid[]) AND c.last_seen_at < sqlc.arg(stale_before)
  ORDER BY c.id FOR NO KEY UPDATE
) l
WHERE m.id = l.id;

-- name: RecordReportedDigests :many
-- Records the digests that a report names for its models, and returns those
-- that the catalog did not have for their model.
INSERT INTO whitetower.catalog_reported_digests (model_id, digest, first_agent_id, first_seen_at)
SELECT unnest(sqlc.arg(model_ids)::uuid[]), unnest(sqlc.arg(digests)::text[]), sqlc.arg(first_agent_id)::uuid,
  sqlc.arg(seen_at)::timestamptz
ON CONFLICT DO NOTHING
RETURNING model_id, digest;

-- name: ExistingDigests :many
-- Which of these digests of these models runtimes reported already.
SELECT d.model_id, d.digest FROM whitetower.catalog_reported_digests d
JOIN (SELECT unnest(sqlc.arg(model_ids)::uuid[]) AS model_id, unnest(sqlc.arg(digests)::text[]) AS digest) a
  ON a.model_id = d.model_id AND a.digest = d.digest;

-- Definitions (RFC-0002, section 4.1) ------------------------------------------

-- name: NamedDefinitions :many
-- The definitions, among these hashes, that a current observation of the
-- instance holds for a tool that is not merged, for one of these agents, and
-- that a report recorded for that tool, with the tool's name: those that
-- ReportDefinitions stores.
SELECT DISTINCT o.definition_sha256::bytea AS definition_sha256, t.name
FROM whitetower.tooling_observations o
JOIN whitetower.catalog_tools t ON t.id = o.tool_id
JOIN whitetower.catalog_reported_definitions d ON d.tool_id = o.tool_id AND d.definition_sha256 = o.definition_sha256
WHERE o.instance_id = sqlc.arg(instance_id) AND o.ended_at IS NULL AND o.agent_id = ANY(sqlc.arg(agent_ids)::uuid[])
  AND o.definition_sha256 = ANY(sqlc.arg(hashes)::bytea[]) AND t.merged_into IS NULL;

-- name: StoreDefinitions :exec
-- Stores definitions as the bytes of their canonical JSON, under the SHA-256
-- of those bytes, which the database checks; one stored already stays.
INSERT INTO whitetower.catalog_tool_definitions (definition_sha256, canonical, stored_at)
SELECT unnest(sqlc.arg(hashes)::bytea[]), unnest(sqlc.arg(canonicals)::bytea[]), sqlc.arg(stored_at)::timestamptz
ON CONFLICT DO NOTHING;

-- Reads ------------------------------------------------------------------------

-- name: ListServers :many
-- A page of the servers that are not merged, by key, that match every filter
-- given; with id, the server with this ID. A server waits for review while it is discovered and
-- not declined.
SELECT s.id, s.key, s.reference, s.transport, s.announced_name, s.announced_version, s.display_form, s.status,
  s.flags, s.first_agent_id, s.first_seen_at, s.last_seen_at, s.version, s.approved_by, s.approved_at,
  ap.display_name AS approver_name, ap.status AS approver_status, s.declined_by, s.declined_at, s.decline_reason,
  dp.display_name AS decliner_name, dp.status AS decliner_status,
  (s.status = 'discovered' AND s.declined_at IS NULL)::boolean AS pending_review
FROM whitetower.catalog_servers s
LEFT JOIN whitetower.principals ap ON ap.id = s.approved_by
LEFT JOIN whitetower.principals dp ON dp.id = s.declined_by
WHERE s.merged_into IS NULL
  AND (sqlc.narg(id)::uuid IS NULL OR s.id = sqlc.narg(id)::uuid)
  AND (sqlc.narg(statuses)::text[] IS NULL OR s.status = ANY(sqlc.narg(statuses)::text[]))
  AND (sqlc.narg(pending_review)::boolean IS NULL
    OR (s.status = 'discovered' AND s.declined_at IS NULL) = sqlc.narg(pending_review)::boolean)
  AND s.flags @> sqlc.arg(flags)::text[]
  AND (sqlc.narg(key)::text IS NULL OR s.key = sqlc.narg(key)::text)
  AND (sqlc.narg(after)::text IS NULL OR s.key > sqlc.narg(after)::text)
ORDER BY s.key
LIMIT sqlc.arg(page_limit);

-- name: ListTools :many
-- A page of the tools that are not merged, by key and ID, that match every
-- filter given; with id, the tool with this ID. A tool waits for review while it is discovered and
-- not declined, or while a reported definition does that differs from its
-- pinned one and that no reviewer approved or declined.
SELECT t.id, t.key, t.kind, t.name, t.server_id, t.agent_id, t.provider, t.type, t.status, t.definition_sha256,
  t.first_agent_id, t.first_seen_at, t.last_seen_at, t.version, t.approved_by, t.approved_at,
  ap.display_name AS approver_name, ap.status AS approver_status, t.declined_by, t.declined_at, t.decline_reason,
  dp.display_name AS decliner_name, dp.status AS decliner_status, t.read_only, t.destructive, t.open_world,
  p.pending_definitions::bytea[] AS pending_definitions,
  ((t.status = 'discovered' AND t.declined_at IS NULL) OR cardinality(p.pending_definitions) > 0)::boolean AS pending_review
FROM whitetower.catalog_tools t
CROSS JOIN LATERAL (
  SELECT ARRAY(
    SELECT d.definition_sha256 FROM whitetower.catalog_reported_definitions d
    WHERE d.tool_id = t.id AND d.approved_at IS NULL AND d.declined_at IS NULL
      AND d.definition_sha256 IS DISTINCT FROM t.definition_sha256
    ORDER BY d.first_seen_at, d.definition_sha256
  ) AS pending_definitions
) p
LEFT JOIN whitetower.principals ap ON ap.id = t.approved_by
LEFT JOIN whitetower.principals dp ON dp.id = t.declined_by
WHERE t.merged_into IS NULL
  AND (sqlc.narg(id)::uuid IS NULL OR t.id = sqlc.narg(id)::uuid)
  AND (sqlc.narg(statuses)::text[] IS NULL OR t.status = ANY(sqlc.narg(statuses)::text[]))
  AND (sqlc.narg(pending_review)::boolean IS NULL
    OR ((t.status = 'discovered' AND t.declined_at IS NULL) OR cardinality(p.pending_definitions) > 0)
      = sqlc.narg(pending_review)::boolean)
  AND (sqlc.narg(key)::text IS NULL OR t.key = sqlc.narg(key)::text)
  AND (sqlc.narg(server_id)::uuid IS NULL OR t.server_id = sqlc.narg(server_id)::uuid)
  AND (sqlc.narg(agent_id)::uuid IS NULL OR t.agent_id = sqlc.narg(agent_id)::uuid)
  AND (sqlc.narg(kinds)::text[] IS NULL OR t.kind = ANY(sqlc.narg(kinds)::text[]))
  AND (sqlc.narg(after_key)::text IS NULL OR (t.key, t.id) > (sqlc.narg(after_key)::text, sqlc.narg(after_id)::uuid))
ORDER BY t.key, t.id
LIMIT sqlc.arg(page_limit);

-- name: ToolArguments :many
-- The arguments that these tools declare, by tool and name.
SELECT tool_id, name, path, transform, type FROM whitetower.catalog_tool_arguments
WHERE tool_id = ANY(sqlc.arg(tool_ids)::uuid[])
ORDER BY tool_id, name;

-- name: LastDefinitionDeclines :many
-- The last decline of a definition of each of these tools.
SELECT DISTINCT ON (d.tool_id) d.tool_id, d.definition_sha256, d.declined_by, d.declined_at, d.decline_reason,
  p.display_name AS decliner_name, p.status AS decliner_status
FROM whitetower.catalog_reported_definitions d
JOIN whitetower.principals p ON p.id = d.declined_by
WHERE d.tool_id = ANY(sqlc.arg(tool_ids)::uuid[])
ORDER BY d.tool_id, d.declined_at DESC, d.definition_sha256;

-- name: ListModels :many
-- A page of the models that are not merged, by key, that match every filter
-- given; with id, the model with this ID. A model waits for review while it is discovered and
-- not declined, or while a reported digest does that differs from its pinned
-- one and that no reviewer approved or declined.
SELECT m.id, m.key, m.provider, m.endpoint, m.name, m.status, m.digest, m.flags, m.first_agent_id,
  m.first_seen_at, m.last_seen_at, m.version, m.approved_by, m.approved_at, ap.display_name AS approver_name,
  ap.status AS approver_status, m.declined_by, m.declined_at, m.decline_reason, dp.display_name AS decliner_name,
  dp.status AS decliner_status, p.pending_digests::text[] AS pending_digests,
  ((m.status = 'discovered' AND m.declined_at IS NULL) OR cardinality(p.pending_digests) > 0)::boolean AS pending_review
FROM whitetower.catalog_models m
CROSS JOIN LATERAL (
  SELECT ARRAY(
    SELECT d.digest FROM whitetower.catalog_reported_digests d
    WHERE d.model_id = m.id AND d.approved_at IS NULL AND d.declined_at IS NULL AND d.digest IS DISTINCT FROM m.digest
    ORDER BY d.first_seen_at, d.digest
  ) AS pending_digests
) p
LEFT JOIN whitetower.principals ap ON ap.id = m.approved_by
LEFT JOIN whitetower.principals dp ON dp.id = m.declined_by
WHERE m.merged_into IS NULL
  AND (sqlc.narg(id)::uuid IS NULL OR m.id = sqlc.narg(id)::uuid)
  AND (sqlc.narg(statuses)::text[] IS NULL OR m.status = ANY(sqlc.narg(statuses)::text[]))
  AND (sqlc.narg(pending_review)::boolean IS NULL
    OR ((m.status = 'discovered' AND m.declined_at IS NULL) OR cardinality(p.pending_digests) > 0)
      = sqlc.narg(pending_review)::boolean)
  AND m.flags @> sqlc.arg(flags)::text[]
  AND (sqlc.narg(key)::text IS NULL OR m.key = sqlc.narg(key)::text)
  AND (sqlc.narg(provider)::text IS NULL OR m.provider = sqlc.narg(provider)::text)
  AND (sqlc.narg(after)::text IS NULL OR m.key > sqlc.narg(after)::text)
ORDER BY m.key
LIMIT sqlc.arg(page_limit);

-- name: LastDigestDeclines :many
-- The last decline of a digest of each of these models.
SELECT DISTINCT ON (d.model_id) d.model_id, d.digest, d.declined_by, d.declined_at, d.decline_reason,
  p.display_name AS decliner_name, p.status AS decliner_status
FROM whitetower.catalog_reported_digests d
JOIN whitetower.principals p ON p.id = d.declined_by
WHERE d.model_id = ANY(sqlc.arg(model_ids)::uuid[])
ORDER BY d.model_id, d.declined_at DESC, d.digest;

-- name: GetDefinition :one
-- A stored definition's canonical bytes, exactly as stored.
SELECT canonical FROM whitetower.catalog_tool_definitions WHERE definition_sha256 = $1;

-- The review -------------------------------------------------------------------
-- A decision reads what it decides on without a lock first, so that a request
-- it refuses takes none, then locks it and reads it again (the design of the
-- halt path, section 2). It locks FOR NO KEY UPDATE, so that the reports that
-- add definitions and digests, which only check that their entry exists, never
-- wait for it.

-- name: ServerForReview :one
SELECT * FROM whitetower.catalog_servers WHERE id = $1;

-- name: LockServerForReview :one
SELECT * FROM whitetower.catalog_servers WHERE id = $1 FOR NO KEY UPDATE;

-- name: ServerReferences :many
SELECT id, reference FROM whitetower.catalog_servers WHERE id = ANY(sqlc.arg(ids)::uuid[]);

-- name: ToolsForReview :many
SELECT * FROM whitetower.catalog_tools WHERE id = ANY(sqlc.arg(ids)::uuid[]) ORDER BY id;

-- name: LockToolsForReview :many
-- Locks tools in the order of their IDs, so that two decisions on the same
-- tools never wait for each other in a cycle.
SELECT * FROM whitetower.catalog_tools WHERE id = ANY(sqlc.arg(ids)::uuid[]) ORDER BY id FOR NO KEY UPDATE;

-- name: DefinitionsForReview :many
-- The definitions that reports brought for these tools: whether a reviewer
-- approved or declined each, and whether the core stores it.
SELECT d.tool_id, d.definition_sha256, (d.approved_at IS NOT NULL)::boolean AS approved,
  (d.declined_at IS NOT NULL)::boolean AS declined, (s.definition_sha256 IS NOT NULL)::boolean AS stored
FROM whitetower.catalog_reported_definitions d
LEFT JOIN whitetower.catalog_tool_definitions s ON s.definition_sha256 = d.definition_sha256
WHERE d.tool_id = ANY(sqlc.arg(tool_ids)::uuid[]);

-- name: ModelsForReview :many
SELECT * FROM whitetower.catalog_models WHERE id = ANY(sqlc.arg(ids)::uuid[]) ORDER BY id;

-- name: LockModelForReview :one
SELECT * FROM whitetower.catalog_models WHERE id = $1 FOR NO KEY UPDATE;

-- name: DigestsForReview :many
-- The digests that runtimes reported for a model: whether a reviewer approved
-- or declined each.
SELECT digest, (approved_at IS NOT NULL)::boolean AS approved, (declined_at IS NOT NULL)::boolean AS declined
FROM whitetower.catalog_reported_digests WHERE model_id = $1;

-- name: ApproveServer :exec
UPDATE whitetower.catalog_servers
SET status = 'approved', approved_by = sqlc.arg(approved_by)::uuid, approved_at = sqlc.arg(approved_at)::timestamptz,
  version = version + 1
WHERE id = sqlc.arg(id);

-- name: ApproveTools :exec
-- Approves tools, each with the definition it pins, none for a built-in tool,
-- and its classification.
UPDATE whitetower.catalog_tools t
SET status = 'approved', definition_sha256 = a.definition_sha256, read_only = a.read_only,
  destructive = a.destructive, open_world = a.open_world, approved_by = sqlc.arg(approved_by)::uuid,
  approved_at = sqlc.arg(approved_at)::timestamptz, version = t.version + 1
FROM (
  SELECT unnest(sqlc.arg(ids)::uuid[]) AS id, unnest(sqlc.arg(definitions)::bytea[]) AS definition_sha256,
    unnest(sqlc.arg(read_only)::boolean[]) AS read_only, unnest(sqlc.arg(destructive)::boolean[]) AS destructive,
    unnest(sqlc.arg(open_world)::boolean[]) AS open_world
) a
WHERE t.id = a.id;

-- name: MarkDefinitionsApproved :exec
UPDATE whitetower.catalog_reported_definitions d
SET approved_by = sqlc.arg(approved_by)::uuid, approved_at = sqlc.arg(approved_at)::timestamptz
FROM (
  SELECT unnest(sqlc.arg(tool_ids)::uuid[]) AS tool_id, unnest(sqlc.arg(definitions)::bytea[]) AS definition_sha256
) a
WHERE d.tool_id = a.tool_id AND d.definition_sha256 = a.definition_sha256;

-- name: DeleteToolArguments :exec
DELETE FROM whitetower.catalog_tool_arguments WHERE tool_id = ANY(sqlc.arg(tool_ids)::uuid[]);

-- name: InsertToolArguments :exec
-- Declares arguments, each path joined with ., which no property name of a
-- declared path holds, and each transform empty when it has none.
INSERT INTO whitetower.catalog_tool_arguments (tool_id, name, path, transform, type)
SELECT unnest(sqlc.arg(tool_ids)::uuid[]), unnest(sqlc.arg(names)::text[]),
  string_to_array(unnest(sqlc.arg(paths)::text[]), '.'), NULLIF(unnest(sqlc.arg(transforms)::text[]), ''),
  unnest(sqlc.arg(types)::text[]);

-- name: ApproveModel :exec
UPDATE whitetower.catalog_models
SET status = 'approved', digest = sqlc.narg(digest), approved_by = sqlc.arg(approved_by)::uuid,
  approved_at = sqlc.arg(approved_at)::timestamptz, version = version + 1
WHERE id = sqlc.arg(id);

-- name: MarkDigestApproved :exec
UPDATE whitetower.catalog_reported_digests
SET approved_by = sqlc.arg(approved_by)::uuid, approved_at = sqlc.arg(approved_at)::timestamptz
WHERE model_id = sqlc.arg(model_id) AND digest = sqlc.arg(digest);

-- name: DeclineServers :many
-- Declines the discovered servers that wait for review: the one with this ID,
-- or those that this agent's reports brought. One of the two is required, so
-- that no mistake declines the whole catalog.
UPDATE whitetower.catalog_servers
SET declined_by = sqlc.arg(declined_by)::uuid, declined_at = sqlc.arg(declined_at)::timestamptz,
  decline_reason = sqlc.arg(reason)::text, version = version + 1
WHERE status = 'discovered' AND declined_at IS NULL AND merged_into IS NULL
  AND (sqlc.narg(id)::uuid IS NOT NULL OR sqlc.narg(agent_id)::uuid IS NOT NULL)
  AND (sqlc.narg(id)::uuid IS NULL OR id = sqlc.narg(id)::uuid)
  AND (sqlc.narg(agent_id)::uuid IS NULL OR first_agent_id = sqlc.narg(agent_id)::uuid)
RETURNING id, key, reference;

-- name: DeclineTools :many
-- Declines the discovered tools that wait for review themselves, as
-- DeclineServers does.
UPDATE whitetower.catalog_tools
SET declined_by = sqlc.arg(declined_by)::uuid, declined_at = sqlc.arg(declined_at)::timestamptz,
  decline_reason = sqlc.arg(reason)::text, version = version + 1
WHERE status = 'discovered' AND declined_at IS NULL AND merged_into IS NULL
  AND (sqlc.narg(id)::uuid IS NOT NULL OR sqlc.narg(agent_id)::uuid IS NOT NULL)
  AND (sqlc.narg(id)::uuid IS NULL OR id = sqlc.narg(id)::uuid)
  AND (sqlc.narg(agent_id)::uuid IS NULL OR first_agent_id = sqlc.narg(agent_id)::uuid)
RETURNING *;

-- name: DeclineDefinitions :many
-- Declines the reported definitions that wait for review: those of the tool
-- with this ID, that one alone when a hash is given, or those that this
-- agent's reports brought.
UPDATE whitetower.catalog_reported_definitions d
SET declined_by = sqlc.arg(declined_by)::uuid, declined_at = sqlc.arg(declined_at)::timestamptz,
  decline_reason = sqlc.arg(reason)::text
FROM whitetower.catalog_tools t
WHERE t.id = d.tool_id AND d.approved_at IS NULL AND d.declined_at IS NULL AND t.merged_into IS NULL
  AND d.definition_sha256 IS DISTINCT FROM t.definition_sha256
  AND (sqlc.narg(tool_id)::uuid IS NOT NULL OR sqlc.narg(agent_id)::uuid IS NOT NULL)
  AND (sqlc.narg(tool_id)::uuid IS NULL OR d.tool_id = sqlc.narg(tool_id)::uuid)
  AND (sqlc.narg(definition_sha256)::bytea IS NULL OR d.definition_sha256 = sqlc.narg(definition_sha256)::bytea)
  AND (sqlc.narg(agent_id)::uuid IS NULL OR d.first_agent_id = sqlc.narg(agent_id)::uuid)
RETURNING d.tool_id, d.definition_sha256;

-- name: DeclineModels :many
-- Declines the discovered models that wait for review themselves, as
-- DeclineServers does.
UPDATE whitetower.catalog_models
SET declined_by = sqlc.arg(declined_by)::uuid, declined_at = sqlc.arg(declined_at)::timestamptz,
  decline_reason = sqlc.arg(reason)::text, version = version + 1
WHERE status = 'discovered' AND declined_at IS NULL AND merged_into IS NULL
  AND (sqlc.narg(id)::uuid IS NOT NULL OR sqlc.narg(agent_id)::uuid IS NOT NULL)
  AND (sqlc.narg(id)::uuid IS NULL OR id = sqlc.narg(id)::uuid)
  AND (sqlc.narg(agent_id)::uuid IS NULL OR first_agent_id = sqlc.narg(agent_id)::uuid)
RETURNING *;

-- name: DeclineDigests :many
-- Declines the reported digests that wait for review, as DeclineDefinitions
-- does.
UPDATE whitetower.catalog_reported_digests d
SET declined_by = sqlc.arg(declined_by)::uuid, declined_at = sqlc.arg(declined_at)::timestamptz,
  decline_reason = sqlc.arg(reason)::text
FROM whitetower.catalog_models m
WHERE m.id = d.model_id AND d.approved_at IS NULL AND d.declined_at IS NULL AND m.merged_into IS NULL
  AND d.digest IS DISTINCT FROM m.digest
  AND (sqlc.narg(model_id)::uuid IS NOT NULL OR sqlc.narg(agent_id)::uuid IS NOT NULL)
  AND (sqlc.narg(model_id)::uuid IS NULL OR d.model_id = sqlc.narg(model_id)::uuid)
  AND (sqlc.narg(digest)::text IS NULL OR d.digest = sqlc.narg(digest)::text)
  AND (sqlc.narg(agent_id)::uuid IS NULL OR d.first_agent_id = sqlc.narg(agent_id)::uuid)
RETURNING d.model_id, d.digest;

-- name: TouchTools :exec
-- Moves the version of the tools whose definitions a decline changed.
UPDATE whitetower.catalog_tools SET version = version + 1 WHERE id = ANY(sqlc.arg(ids)::uuid[]);

-- name: TouchModels :exec
-- Moves the version of the models whose digests a decline changed.
UPDATE whitetower.catalog_models SET version = version + 1 WHERE id = ANY(sqlc.arg(ids)::uuid[]);

-- Applying the redaction rules again (CORE-11) -------------------------------------
-- The job reads entries without a lock, then locks those it changes in the
-- order of their IDs, FOR NO KEY UPDATE: a reference is no key column, since
-- only a partial unique index covers it.

-- name: ServersFrom :many
-- A page of servers, merged or not, after the ID given, in the order of
-- their IDs.
SELECT id, reference, display_form, flags FROM whitetower.catalog_servers
WHERE id > sqlc.arg(after) ORDER BY id LIMIT sqlc.arg(page_limit);

-- name: LockServers :many
SELECT * FROM whitetower.catalog_servers WHERE id = ANY(sqlc.arg(ids)::uuid[]) ORDER BY id FOR NO KEY UPDATE;

-- name: LiveServersWithReference :many
-- The server that is not merged with this reference, if any.
SELECT * FROM whitetower.catalog_servers WHERE reference = $1 AND merged_into IS NULL;

-- name: RewriteServer :exec
UPDATE whitetower.catalog_servers
SET reference = sqlc.arg(reference), display_form = sqlc.narg(display_form), flags = sqlc.arg(flags)
WHERE id = sqlc.arg(id);

-- name: MergeServers :exec
-- Merges servers into another, each taking the reference that they share.
UPDATE whitetower.catalog_servers
SET merged_into = sqlc.arg(merged_into)::uuid, merged_at = sqlc.arg(merged_at)::timestamptz,
  reference = sqlc.arg(reference), display_form = sqlc.narg(display_form), flags = sqlc.arg(flags)
WHERE id = ANY(sqlc.arg(ids)::uuid[]);

-- name: ToolsOfMergedServers :many
-- At most so many tools that are not merged of servers that are, in the
-- order of their IDs.
SELECT t.id, t.name, t.server_id, t.first_agent_id, t.first_seen_at, t.last_seen_at
FROM whitetower.catalog_tools t
JOIN whitetower.catalog_servers s ON s.id = t.server_id
WHERE s.merged_into IS NOT NULL AND t.merged_into IS NULL
ORDER BY t.id
LIMIT sqlc.arg(page_limit);

-- name: ServerItBecame :one
-- The server that is not merged that a server became, through every merge.
WITH RECURSIVE chain AS (
  SELECT c.id, c.merged_into FROM whitetower.catalog_servers c WHERE c.id = $1
  UNION ALL
  SELECT n.id, n.merged_into FROM whitetower.catalog_servers n JOIN chain ON n.id = chain.merged_into
)
SELECT s.id, s.key FROM chain JOIN whitetower.catalog_servers s ON s.id = chain.id WHERE chain.merged_into IS NULL;

-- name: LiveToolsOfServer :many
-- The tools that are not merged of a server, with these names.
SELECT id, name FROM whitetower.catalog_tools
WHERE server_id = sqlc.arg(server_id) AND name = ANY(sqlc.arg(names)::text[]) AND merged_into IS NULL;

-- name: MergeTools :exec
-- Merges each tool into the one given with it.
UPDATE whitetower.catalog_tools t SET merged_into = a.merged_into, merged_at = sqlc.arg(merged_at)::timestamptz
FROM (SELECT unnest(sqlc.arg(ids)::uuid[]) AS id, unnest(sqlc.arg(into_ids)::uuid[]) AS merged_into) a
WHERE t.id = a.id;

-- name: ModelsFrom :many
-- A page of models, merged or not, after the ID given, in the order of their
-- IDs.
SELECT id, provider, endpoint, name, flags FROM whitetower.catalog_models
WHERE id > sqlc.arg(after) ORDER BY id LIMIT sqlc.arg(page_limit);

-- name: LockModels :many
SELECT * FROM whitetower.catalog_models WHERE id = ANY(sqlc.arg(ids)::uuid[]) ORDER BY id FOR NO KEY UPDATE;

-- name: LiveModelsWith :many
-- The model that is not merged with this provider, endpoint and name, if any.
SELECT * FROM whitetower.catalog_models
WHERE provider = sqlc.arg(provider) AND endpoint = sqlc.arg(endpoint) AND name = sqlc.arg(name) AND merged_into IS NULL;

-- name: RewriteModel :exec
UPDATE whitetower.catalog_models SET endpoint = sqlc.arg(endpoint), flags = sqlc.arg(flags) WHERE id = sqlc.arg(id);

-- name: MergeModels :exec
-- Merges models into another, each taking the endpoint that they share.
UPDATE whitetower.catalog_models
SET merged_into = sqlc.arg(merged_into)::uuid, merged_at = sqlc.arg(merged_at)::timestamptz,
  endpoint = sqlc.arg(endpoint), flags = sqlc.arg(flags)
WHERE id = ANY(sqlc.arg(ids)::uuid[]);

-- name: DeclarationsFrom :many
-- A page of declarations after the agent given, in the order of their
-- agents.
SELECT agent_id, declaration FROM whitetower.tooling_declarations
WHERE agent_id > sqlc.arg(after) ORDER BY agent_id LIMIT sqlc.arg(page_limit);

-- name: RewriteDeclaration :exec
-- Writes a declaration redacted again, which keeps its version: what it
-- declares is the same, less the secrets the rules name.
UPDATE whitetower.tooling_declarations SET declaration = sqlc.arg(declaration) WHERE agent_id = sqlc.arg(agent_id);
