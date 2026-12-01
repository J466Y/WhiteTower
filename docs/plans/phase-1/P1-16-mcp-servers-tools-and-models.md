# P1-16: MCP servers, tools and models

| | |
| --- | --- |
| **Phase** | 1 Core MVP |
| **Status** | In progress (4 of 8 pull requests) |
| **Size** | L, in eight pull requests, about five weeks (see [progress notes](#progress-notes)) |
| **Depends on** | P1-04 for steps 1 to 4; RFC-0002 in the contracts ([P0-03](../phase-0/P0-03-module-contracts.md), step 12) and P1-06 for steps 5 and 6; P0-03 step 12, the blocks record and the mock module of P1-07 (steps 5 and 8), the harness of P1-08 (step 10) and the accepted design of the halt path for step 7 |
| **Unblocks** | The wiring of tooling reports in P1-07 (its step 7), the catalog steps of P1-09, P1-10.6 and P1-10.7, the catalog commands of P1-11, the catalog flows of P1-12.2, P1-13, P1-14 |
| **Requirements** | CAT-01 to CAT-10, NFR-24; backend of UI-10; the catalog part of API-04 |
| **Decisions** | [RFC-0002](../../rfcs/0002-mcp-servers-tools-and-models.md), ADR-0005, ADR-0011 |

## Goal

The core knows which MCP servers, tools and models each governed agent has, including the tools its model provider runs for it. People review them in a catalog, approve or block them for the whole organization, and enable them agent by agent. Enforcement points then let an agent use only what is enabled for it, in the ways its policies allow: the MCP servers, tools and models say what an agent can do, and usage rules in policies say how (decision of the maintainer, 2026-10-13).

## Scope

**In:** the core's side of RFC-0002:

- the catalog of MCP servers, tools and models, with review, classification and pinned definitions and digests;
- per-agent enablement, with requests and approvals, and immediate disables;
- the tooling that owners and operators declare for agents without an enforcement point;
- observations and definitions from the tooling reports of enforcement points (the logic behind `ReportTooling` and `ReportDefinitions`);
- organization-wide blocks, published in the watch stream;
- the content of each bundle's catalog file, and the argument declarations and types of its Cedar schema;
- usage rules: their form, their compiler to Cedar, and the generator that P1-06's check at submission calls;
- the core event types of RFC-0002, the public API and metrics.

**Out:**

- RFC-0002's contract text, protobuf, schemas and vectors ([P0-03](../phase-0/P0-03-module-contracts.md), step 12);
- the bundle builder, the seeded policies and the check of `@rule` statements at submission (P1-06, through interfaces it defines and this plan implements);
- the transport of the module API: P1-07 wires `ReportTooling` and `ReportDefinitions` to step 4, and carries the blocks of step 7 in the watch stream, as it wires ingestion to P1-02;
- the enforcement point's side: discovery, references, redaction, the catalog check, exposure, provider-run tools and arguments (P1-09);
- the console (P1-10.7) and the CLI (P1-11);
- the MCP network gateway (Phase 2), stateful usage rules (Phase 2), imports from endpoint security tools (Phase 3 discovery).

## Deliverables

- `internal/catalog`: entries, definitions, enablement, declared tooling, observations, blocks and the usage-rule compiler, with its queries in `internal/catalog/queries` and their generated code in `internal/catalog/catalogdb` (a new block in `sqlc.yaml`).
- `internal/api/rest/catalog.go`, with the OpenAPI operations of step 1, and `Catalog` in `rest.Options`.
- `metrics.NewCatalog`, and the wiring in `cmd/whitetower/main.go`. Its variable `catalog`, which holds the event catalog, becomes `eventCatalog`, so it no longer shadows the new package.
- New migrations, one in each pull request that needs tables, with the tables of [domain model section 3.9](../../architecture/domain-model.md#39-mcp-servers-tools-and-models): the catalog's in pull request 1; enablement, the wider check on `inbox_items.kind` and the defaults of the two settings in pull request 2; observations, definitions and the default of `catalog.redaction_rules` in pull request 3; blocks and unblock requests in pull request 6, after the halt path's design is reviewed.
- The permissions of step 1 in `internal/authz`.
- The core event types of RFC-0002, section 9, each with its schema, example, catalog entry, rule in `internal/audit/facts.go` and line in `internal/audit/testdata/facts.json` (AGENTS.md, "Audit events").
- Security tests ST-75, ST-80 and ST-81.

## Steps

### 1. Decisions, permissions and API first

- **Open questions of RFC-0002.** The maintainer answered them on 2026-10-21, and the RFC records the answers:
  - the advisory committee approves catalog entries (not the steering committee);
  - adding a usage rule needs approval, like any policy text: how many distinct people of the approving committee must approve a version is the setting `policy.approval_quorum`, which the platform administrator sets, 1 by default for each scope and at most 5 (P1-06, step 4); an urgent restriction uses a disable or a block, which take effect at once;
  - no agent may use every approved entry without enabling each one, not even with non-production credentials;
  - the limits stay: 256 servers, 4,096 tools and 256 models per report, references of at most 2 KiB, one report's worth of each agent's entries waiting for review, 500 active blocks;
  - no context field is reserved now for stateful usage rules (Phase 2);
  - the catalog neither imports tooling from endpoint security tools nor exports enabled tooling to coding agents' allowlists in the MVP: both come later;
  - numbers in usage rules are integers for now; the pilot's feedback decides whether decimals come later.
- **Permissions.** Nine new permissions in `internal/authz`, named like the existing ones, with the rows of the permission matrix (requirements, section 5.2.1):

  | ID | Grants |
  | --- | --- |
  | `catalog.view` | Steering, advisory, owner, operator, auditor and admin: all |
  | `catalog.entry.approve` | Advisory: approves or declines entries, definitions and digests |
  | `catalog.block.issue` | Steering, advisory, operator |
  | `catalog.unblock.request` | Steering, advisory, operator |
  | `catalog.unblock.approve` | Steering, advisory |
  | `tooling.enable.request` | Advisory: all; owner: own |
  | `tooling.enable.approve` | Advisory |
  | `tooling.disable` | Advisory: all; owner: own; operator: all |
  | `tooling.declare` | Owner: own; operator: all |

  - Each is mapped to its operations in `Authorizer.registerDefaults`; an operation missing there is refused.
  - The permission matrix test (ST-17) grows from 25 to 34 permissions, so it checks 7 × 34 = 238 pairs, and `resttest/testdata/me.json` is regenerated.
  - **Separation of duties.** Nobody approves their own request to enable or to unblock: `authz.CheckApproval`, with the requester as the author, and the same check again in the database, as `reject_self_approval` and `halt_release_two_people` do.
  - **Break-glass** gets none of them, not even `catalog.view`: it halts, and reads only what P1-03 lets it read (HUM-06, ST-20).
  - **`own`** passes the middleware, so each handler checks ownership, with P1-04's ownership check rather than another copy of `IsAgentOwner`.
- **API.** OpenAPI operations under the tag `catalog`, reviewed with P1-10.7:
  - the catalog: list and read servers, tools and models; approve an entry, a new definition or a new digest, with its classification and the arguments policies may see, or decline it; block; request and approve unblocking; the active blocks and their spread;
  - an agent's tooling, under `/agents/{id}` from P1-04: what is observed, enabled and declared; request enabling; approve; disable; declare tooling for an agent without an enforcement point;
  - compile a usage rule into its Cedar statements, for the console's forms and for policy-as-code repositories, so that nothing else needs a compiler (`catalog.view`).
- **API conventions,** as P1-02 and P1-03 built them:
  - entries, requests and blocks have UUIDv7 IDs in their paths; keys, which contain slashes, are query filters;
  - members and parameters are camelCase (`readOnly`, `openWorld`, `definitionSha256`), although bundles and events use snake_case;
  - lists are objects with a named array and `nextCursor`, with `limit` and `cursor` (`rest.PageSize`, `rest.EncodeCursor`, `rest.DecodeCursor`);
  - updates take `If-Match` with the row's version (`rest.ETag`, `rest.IfMatch`, `rest.Stale`);
  - refusals that come from state, such as a request already pending, an entry not approved or the cap of 500 blocks, answer with the code `conflict` (409), which P1-04 added to `internal/api/rest/problem/problem.go` and to the [errors reference](../../reference/api-errors.md);
  - error details name nothing internal: never `err.Error()`.

**Done when:** the operations are merged and agreed with the console side, the permission tests cover every new row of the matrix, and for every `own` grant an owner is refused on an agent they do not own.

### 2. Catalog

- **Entries.** Servers, tools and models, with the references and keys of RFC-0002, section 3, matched as exact strings. The core assigns keys, unique in the catalog and immutable once an entry is approved, except the agent's own tools (`agent/<name>`), whose entries belong to their agent. This step fixes the grammar of keys (server slugs, the reserved `agent` and `provider.<provider>`, model names that keep their dots), and P0-03 step 12 uses it in the schema of the catalog file. A server's slug comes from the name it announces or from its host, never from a command line, whose paths can hold a user name: events carry keys in clear (RFC-0002, section 3). A model's key starts with its provider's slug when its endpoint is one that the core knows as that provider's default (`openai/gpt-4o`): a table of the core's own, which shapes only keys, since references always carry the endpoint (RFC-0002, section 3).
- **States.** `discovered` or `approved`; an entry shows as blocked while an active block covers it (step 7).
  - Approving a tool pins the hash of its definition, which must be stored (step 4). A tool of an MCP server can be approved only once its server is; approving a server can approve its tools at once, but the reviewer still sees each definition in full.
  - **Declining.** The reviewer can decline an entry, a new definition or a new digest, with a reason. It leaves the queue of what waits for review and stays not approved, so it stays denied; it can still be approved later, and reports of it bring it back to the queue only with a new definition or digest. Reviewers can decline at once every entry that waits for review from one agent.
  - Approving a self-hosted model pins the digest of its weights when the runtime reported one.
  - The reviewer classifies each tool (`read_only`, `destructive`, `open_world`), starting from the MCP annotations or, without them, from the protocol's conservative defaults, and declares the arguments policies may see, with their types from the tool's input schema. A path goes through objects only, and a property whose name has `.` or `:` cannot be declared (RFC-0002, section 7.5).
- **Changed definitions and digests.** A reported definition or digest that differs from the approved one waits for review, while the approved one stays pinned: enforcement points deny the tool or the model, and hide the tool, until the new one is approved (RFC-0002, section 7.1).
- **Argument declarations stay stable.** A declaration that an active policy version reads cannot be withdrawn, and a declared argument's type cannot change while an active usage rule uses it (RFC-0002, section 7.5).
- **Unpinned packages.** Local servers launched through `npx`, `uvx`, `pipx run` or `bunx` without an exact version are flagged for reviewers (T-77).
- **Secrets in URL paths.** A reference whose URL path has a segment that looks random, long and mixing letters and digits, is flagged for reviewers, who can ask the administrator for a redaction rule (CAT-10, T-76). When the rules change, the core applies them to the references the catalog holds: an entry keeps its status, and entries that become one are merged, the merged entry approved only if each of them was and enabled for an agent only if each was, so a merge never approves or enables anything.
- **Redaction.** Everything stored or logged from a report is redacted again (CORE-11), with the deployment's redaction rules (step 4).
- **Events:** `whitetower.catalog.discovered.v1`, `whitetower.catalog.approved.v1` (actor: the reviewer), `whitetower.catalog.declined.v1` (actor: the reviewer, with the reason), `whitetower.catalog.definition_changed.v1`. They carry keys and the SHA-256 of references, never references in clear, descriptions or schemas (NFR-20). The hash keeps a reference's text out of the audit log, but it is not a pseudonym, since a local path that can be guessed can be checked against it, so references and display forms are shown only to those with `catalog.view` (RFC-0002, Privacy). An event lists at most 100 entries, so it stays within the 64 KiB of an event; more take several events. `catalog.*` events have no subject, so owners' audit reads, which filter on the agent, never show them.

**Done when:** every transition and every refusal is tested, a definition or digest change keeps the approved one pinned, only the advisory committee approves or declines, a declined entry leaves the queue and stays denied, and no event carries a reference, a description or a schema.

### 3. Enablement and declared tooling

- **Enabling.** The owner or the advisory committee requests enabling tools and models for an agent, with a reason; someone other than the requester approves (HUM-04, step 1). A request can name an MCP server, to enable its approved tools at once. Only approved entries can be enabled, and never for a retired or rejected agent.
- **Disabling** takes effect at once: the owner, the advisory committee or an operator disables, with a reason. Enabling again needs a new request.
- **History.** A request is decided once and never changes afterwards, and each change writes its event: `whitetower.tooling.enabled.v1` (actor: the approver) and `whitetower.tooling.disabled.v1` (actor: who disabled, with the reason). `tooling.*` events have the agent as their subject.
- **Lifecycle.** Enabling tooling is part of "policy and harness assignment", between `validated` and `ready`; it is not a guard of the lifecycle (P1-04, step 5).
- **Reviews.** Each enabled entry keeps when it was last used (`agent_tooling.last_used_at`), never by a write per decision: a job reads, from `audit_events` by type and ingestion time, the `decision.made` events that allowed `tool.invoke` or `model.invoke` and the `action.executed` events of provider-run calls, takes the resource's key from their canonical bytes, keeps its cursor in `job_state`, and updates each agent's entry at most once per run. P1-04's periodic reviews read, through an interface this plan implements, the enabled tooling unused for `lifecycle.review_unused_tooling_days` (90 by default), as candidates to disable (CAT-09).
- **Settings.** `lifecycle.review_unused_tooling_days` and `catalog.pending_entries_per_agent` are rows of the `settings` table, which administrators edit at runtime through P1-17's API (domain model section 5): pull request 2's migration inserts their defaults, and the core reads them from that table, not from `internal/platform/config`. Pull request 2 registers both with P1-17, each with its validator, or P1-17 registers them on this plan's behalf if it lands second. The maintainer accepted these rules on 2026-10-22:
  - `lifecycle.review_unused_tooling_days` is a number of days from 1 to 730, as the review intervals are (P1-17, step 6);
  - `catalog.pending_entries_per_agent` is an object with one member for each bound of its default (domain model, section 5), none missing and no other, each a whole number from 1 to ten times its default;
  - a change of either key notifies the steering committee (P1-17, step 4), since raising `catalog.pending_entries_per_agent` loosens the bound of DC-10, and a longer `lifecycle.review_unused_tooling_days` keeps unused tooling off the candidates to disable that reviews list (CAT-09).
- **Declared tooling.** Owners and operators can declare the tooling of agents without an enforcement point, so that the inventory is complete; nothing enforces it (CAT-08). It is accepted only for agents below coverage C2, read through P1-04's coverage function (step 8), or, until that lands, for agents that no enforcement point instance serves. Each change to declared tooling writes `whitetower.tooling.observed.v1`, with the person as its actor.
- **Inbox.** Pull request 2's migration widens the check on `inbox_items.kind` with entries and definitions waiting for review, requests to enable tooling and requests to unblock (P1-04, step 10).

**Done when:** separation of duties holds on every path, through the API and in the database (ST-81), a disable is recorded at once, and a review lists the unused enabled tooling (tests with a fake clock).

### 4. Observations and definitions from tooling reports

The logic behind `RegistryService.ReportTooling` and `RegistryService.ReportDefinitions`, which P1-07 wires to them. Like P1-02's ingestion, it takes its caller as input, for example a `catalog.ReportCaller` with the instance's ID and the agents it serves, as `audit.IngestCaller` does, and does not build the module registry.

- **Validation and limits.** The report's schema, its counts and sizes (RFC-0002, section 4.2), kept as constants as `audit.MaxBatchEvents` is, and a rate limit per instance and agent (`internal/platform/ratelimit`, as ingestion's). Every string has a limit: references, endpoints and display forms 2 KiB, names and titles 256 bytes, versions, providers, built-in tools' types and digests 128 bytes, descriptions 16 KiB, schemas 64 KiB and annotations 4 KiB. A report or a `ReportDefinitions` call over these limits is refused as a whole, which P1-07 answers with `INVALID_ARGUMENT`: enforcement points leave out what does not fit them (EP-13).
- **Reports never authorize** (CORE-10). New references become `discovered` entries, the agent's own tools entries of that agent, and changed definitions and digests wait for review; nothing is approved, enabled or unblocked.
- **A bound on what waits for review** (CORE-13, DC-10). For each agent, what its reports brought that still waits for review is bounded: new entries of each kind, and new definitions and digests of known entries, one report's worth by default (256 servers, 4,096 tools, 256 models, and as many new definitions as tools), a setting administrators can change through P1-17's API (`catalog.pending_entries_per_agent`, step 3). Beyond it, the report is still recorded, but what is new is left out, and the response says how much: a new entry stays unknown, and a new definition or digest is not stored, so the tool or the model stays denied. Approving or declining frees room, so a compromised agent cannot make the catalog, or the reviewers' queue, grow faster than people decide.
- **Definitions.** The response lists the definition hashes the core lacks. `ReportDefinitions` stores each definition under the hash the core recomputes (SHA-256 of the canonical JSON that RFC-0002 section 3 defines: RFC 8785, with integers written exactly whatever their size; the vectors of P0-03 step 12 then check it on both stacks). It refuses on its own, and lists in the response, a definition that matches no hash named in the calling instance's current reports, for any of its agents, and still stores the others (RFC-0002, section 4.1). `github.com/gowebpki/jcs`, which the audit log and the reference bundle verifier use, rounds integers beyond 2^53 (it writes 18446744073709551615 as 18446744073709552000), so definitions need a writer of their own that keeps integer literals exact, for example one that decodes with `json.Decoder.UseNumber` and formats other numbers with `jcs.NumberToJSON`; events, which are I-JSON, keep `gowebpki/jcs`. Definitions are stored as their canonical bytes, as `audit_events.canonical` is, never re-encoded (JSONB would refuse some strings and reorder members), so every stored hash can be recomputed.
- **Redaction rules.** `catalog.redaction_rules` holds the deployment's rules (RFC-0002, EP-14): `url_prefixes`, at most 100 absolute `http` or `https` URLs, normalized as RFC-0002 section 3 says and ending in `/`, and `flags`, at most 100 names of letters, digits, `-` and `_`, without leading dashes. It is empty by default (domain model, section 5): a row of the `settings` table that pull request 3 inserts and registers with P1-17, with its validator. A change notifies the steering committee (P1-17, step 4), since removing a rule lets secrets reach the catalog, and, from pull request 4 on, rebuilds every bundle. The core applies the rules to everything it stores or logs from a report, including a first report sent before the agent's first bundle (CORE-11).
- **Observations.** For each agent, the entries observed, with each tool's origin (`agent` or `provider`, which can differ between agents for the same remote server) and when each was first and last seen, so the console shows tooling waiting for a decision, and enabled tooling the agent no longer has. A report replaces its instance's previous one for that agent: what it leaves out is marked as no longer observed, never deleted.
- **Events.** `whitetower.tooling.observed.v1` is written only when the observed set changes; it and the events of step 2 that a report causes carry the instance's ID in their data, and their actor is the system. A report's new entries go into `catalog.discovered.v1` events of at most 100 entries each.

**Done when:** a report makes nothing usable (ST-75); oversized and too frequent reports are refused, and new entries, definitions and digests beyond the bound are left out; a definition whose recomputed hash matches no reported one is refused, while the others of its call are stored; and canary secrets placed in a report never reach the database or an event.

### 5. Bundles (with P1-06, once RFC-0002 is in the contracts)

P1-06 builds the bundles; this plan supplies, through the interfaces P1-06 defines:

- **the catalog file's content,** `catalog.json` in format `whitetower.catalog.v1`: the entries enabled for the agent and those observed for it, with their status, enablement, pinned definition and digest, classification, each tool's origin as the agent's observations give it, the arguments policies may see, and the deployment's redaction rules (step 4). It holds no observation times, so that a report that changes nothing else rebuilds nothing. It fits the room that P1-06's builder leaves under the limit of step V1: the enabled entries first, then the observed ones, those seen most recently first, while they fit (RFC-0002, section 5);
- **the argument declarations and their types,** from which P1-06 generates each bundle's Cedar schema, with one `ToolArgs` record per tool (RFC-0002, section 7.6);
- **the rebuild triggers,** through P1-06's chunked rebuild (step 6 of P1-06): a change to an agent's enablement or observations rebuilds its bundle, coalesced per agent, a change to a shared entry rebuilds the bundles of the agents that observe or enable it, and a change of the redaction rules rebuilds every bundle. Blocks never rebuild bundles.

Pull request 4 also refuses, in step 3's enabling, a request whose approval would take the agent's bundle over the limit of step V1 (`conflict`), with that reason.

**Done when:** the same inputs give the same catalog file, a report makes nothing enabled in any catalog file, a disable reaches the agent's next bundle, and the kit's reference bundle verifier (`test/conformance/bundle`) accepts a bundle with its catalog file.

### 6. Usage rules (with P1-06, once RFC-0002 is in the contracts)

- **The form** of RFC-0002, section 8: tools, conditions on arguments, operators, transforms, and `if_absent` (missing arguments match by default).
- **The compiler** turns a rule into two Cedar `forbid` statements per tool, each annotated with `@rule`, the canonical JSON of the rule's ID and description, the statement's tool and the rule's conditions: one on `tool.invoke`, with the rule's conditions, and one on `tool.expose` unless `context.calls_decided`, so that a tool whose calls are not decided is never offered to a model (RFC-0002, sections 7.3 and 8). It takes argument types from the declarations, because a condition compiles differently for a string and for a set (`in` becomes `contains` on a string and `containsAny` on a set), and refuses an operator that the argument's type does not take, and a list of values that is empty or of the wrong length (RFC-0002, section 8).
- **The generator interface** that P1-06's check at submission calls (step 3 of P1-06): a version whose `@rule` statements differ from what the compiler produces from their annotations is refused, so the form the console shows is what runs.
- **Validation.** Generated rules validate in strict mode against one Cedar schema covering the whole catalog, for global versions, and against the agent's schema for agent-specific ones. The arguments of the agent's own tools (`agent/<name>`) appear only in their agent's schema, so global versions cannot read them, and the API and the console refuse a global usage rule on such a tool (RFC-0002, section 7.5).

**Done when:** generated rules validate with `cedar-go` in strict mode, a hand-edited rule statement is refused through P1-06's check, and the vectors of transforms and missing arguments, shared with P1-09 (ST-79), pass on the core's compiler.

### 7. Blocks (once RFC-0002 is in the contracts)

Blocks travel on the halt path, which must never become a bottleneck (NFR-03). One design note covers them with P1-07's governance state service and acknowledgements and with P1-08's halts; it is in [P1-08's progress notes](P1-08-kill-switch.md#progress-notes), accepted on 2026-10-20, and changes to it are reserved for the reviewer ([AGENTS.md](../../../AGENTS.md)).

- **Blocks** cover a server and its tools, a tool, a model, every model of a provider or every model of an endpoint, named by reference and published as the SHA-256 of the reference's string form (RFC-0002, section 6). A block takes effect at once, with a reason; lifting it needs an unblock request and the approval of someone else (step 1). At most 500 are active.
- **Publication.** Blocks travel in their own record of the watch stream, never in the fleet record, through P1-07's governance state service, and only enforcement points' streams carry them. As the halt path's [design note](P1-08-kill-switch.md#progress-notes) says (section 9), a block is issued or lifted in a transaction of its own, which stamps only its `catalog_blocks` row and never the fleet state or an agent's state. It takes its version from the version counter, through `StateVersions.Next`, and is committed without waiting for any bundle (CORE-12). The issuing transaction checks the cap of 500 active blocks after `Next`, under the version counter, where no concurrent issue can race it. The version columns of `catalog_blocks` get the version-check trigger of the note's section 2. Blocks never change an entry's status and never rebuild a bundle.
- **Propagation.** Enforcement points acknowledge at once, for at least one of the agents they serve, a state version at or above the one that carries a block (EP-15). The spread of each block comes from `instance_agents.observed_state_version`, through P1-08's tracking keyed by state version, and counts enforcement points only.
- **Break-glass** cannot block (step 1).
- **Events:** `whitetower.catalog.blocked.v1` (actor: the issuer, with the reason) and `whitetower.catalog.unblocked.v1` (actor: the approver), each with the block's ID and the state version; `blocked` also carries the block's kind, the SHA-256 of what it covers and the key of the entry it covers when the catalog has one.

**Done when:** ST-80 passes with the harness of P1-08: the runs of P1-08 step 10, with their background load, run again with 100 block changes and 500 active blocks ([design note](P1-08-kill-switch.md#progress-notes), sections 11 and 14); a block reaches every mock enforcement point within NFR-24, and halts of one agent and of the fleet still meet NFR-03. Lifting needs a second person (ST-81). The rules of the blocks record and EP-15's acknowledgement stay provisional until the live test of P1-09 step 14 confirms them with real enforcement points (the maintainer's decision of 2026-10-26).

### 8. Metrics

`whitetower_catalog_entries` by kind and status, `whitetower_catalog_reports_total` by outcome, `whitetower_catalog_blocks_active`, and the propagation of blocks, measured like that of halts. No label takes a value that a client chose: keys and references never become labels.

**Done when:** the metrics appear on the operations listener, and the propagation of blocks is in the report of ST-80.

## Acceptance criteria

- A report alone never approves, enables or unblocks anything, and beyond an agent's bound what it brings is left out (ST-75). An enabled tool is listed as enabled in the agent's catalog file, and a disabled one leaves it with the next bundle (step 5).
- A changed tool definition is denied and hidden until its new definition is approved (with P1-09, ST-76).
- Nobody approves their own request to enable or to unblock (ST-81).
- Usage rules made with the form validate in strict mode, and a hand-edited rule statement is refused.
- A block reaches every connected enforcement point within NFR-24, and halts with 500 active blocks still meet NFR-03 in the runs of P1-08 step 10, with their background load and 100 block changes (ST-80).
- The security tests assigned to this plan in the [security test catalog](../../security/security-tests.md#p1-16-mcp-servers-tools-and-models) pass: ST-75, ST-80 and ST-81.

## Risks and open questions

| Risk or question | Mitigation or owner |
| --- | --- |
| RFC-0002 changes in its review | Steps 1 to 4 do not touch the contracts; steps 5 to 7 wait for P0-03 step 12 |
| The RFC's review delays steps 5 to 7 | The maintainer reviews it provisionally right after RFC-0001 is accepted, with no minimum period ([GOVERNANCE.md](../../../GOVERNANCE.md#rfc-process)) |
| Reports flood the catalog, or reviewers | Limits, rate limits and the bound on each agent's entries waiting for review (CORE-13, DC-10); discovered entries stay inert; approving a server can approve its tools at once, each definition still shown (T-74, T-75) |
| The Go core and the Python enforcement point compute different definition hashes (integers beyond 2^53, `null` members, an SDK's objects instead of the wire form, Unicode, key order) | RFC-0002's canonical JSON, which writes integers exactly; definition-hash vectors run on both stacks (P0-03 step 12); the core recomputes every hash |
| Blocks slow halts | Their own record, hashes, a cap, no bundle rebuilds, and measurement with P1-08's harness (T-80, DC-9) |
| `cedar-go` and `cedarpy` disagree on generated rules | Vectors shared with P1-09 run against both in CI |
| P1-04's reviews need this plan's unused-tooling list, and this plan needs P1-04's agents | P1-04 defines the interface and stubs it until step 3 lands |

## Notes for implementers

- `internal/catalog` is a domain package: it imports neither `internal/api` nor `pkg/`.
- References and keys follow RFC-0002, section 3, exactly. The enforcement point computes references, and the core only compares them as strings.
- Store every time you compare later with the injected clock (AGENTS.md, pitfalls).
- Reported text is untrusted: it is logged only through `logging.Sanitize`, and the console and the CLI show it as plain text (T-76).
- Do not copy these deviations of earlier plans: lists returned as bare arrays, `err.Error()` in problem details, checks of role names in handlers, and a principal's ID as an event's subject.
- In REST tests, pass `Authorizer: authz.NewAuthorizer()` in the `rest.Options` given to `resttest.New`, which otherwise allows everything (`audit_test.go` does the same with `rest.Handler`), so the matrix's refusals are tested.

## Progress notes

The plan lands in eight pull requests: the first is in three parts (the maintainer's decision of 2026-11-17), each from `main` once the one before is merged.

| Pull request | Steps | Status |
| --- | --- | --- |
| 1a. Permissions and API | 1: the nine permissions, and every operation of the plan, answering `not_implemented` until built | Done |
| 1b. Catalog entries | 2: the catalog's tables, the key grammar, entries and changed definitions and digests, the flags for unpinned packages and secrets in URL paths, `catalog.discovered` and `catalog.definition_changed`, and the reads | Done |
| 1c. Catalog review | 2: approving and declining, classification and declared arguments, `catalog.approved` and `catalog.declined` | Done |
| 2. Enablement and declared tooling | 3; ST-81 for enabling | Done |
| 3. Observations and definitions | 4; ST-75; from step 2, the redaction rules applied again to what the catalog holds, the merge of entries that become one, and the core's redaction of reports | Not started |
| 4. Bundles | 5, with P1-06; needs P0-03 step 12 | Not started |
| 5. Usage rules | 6, with P1-06 | Not started |
| 6. Blocks and metrics | 7, 8; ST-80, ST-81 for unblocking; needs P1-07's blocks record and the accepted design | Not started |

### 2026-11-16: what P0-03 step 12 leaves to this plan

The reviews of P0-03 step 12's parts left these to P1-16. Each keeps what the core writes into a catalog file, or into a usage rule, within what enforcement points accept, so that no report can block an agent's bundles:

| From | What P1-16 does |
| --- | --- |
| Part 3c (2026-11-11) | Refuses a lone surrogate or a noncharacter where a report brings a string, since a catalog file is I-JSON and step V7 refuses one that holds them |
| Part 3c | Refuses to approve a tool that is not built-in without its definition hash, which the catalog file's schema requires of an approved tool |
| Part 3d-2 (2026-11-16) | Decides how a catalog entry's `origin` is set, since who runs a remote MCP server's tool can differ from one agent to another. Policies on whether calls are decided read `calls_decided`, never `origin` (contracts, section 6.10) |
| Part 3d-3 (2026-11-16) | Refuses a control character (U+0000 to U+001F, U+007F) where a report brings a tool's name or an argument's path, since the generator of usage rules refuses one in a tool key or an argument name (contracts, section 6.11) |

### 2026-11-17: permissions and the agreed API (pull request 1a)

- **The split** (the maintainer's decision of 2026-11-17). Pull request 1 is in three parts, about 2,200, 2,100 and 1,800 changed lines without generated code: 1a, the permissions and the whole API; 1b, the catalog's tables, the key grammar, entries and changed definitions and digests with their flags, the events `catalog.discovered` and `catalog.definition_changed`, and the reads; 1c, approving and declining, with the events `catalog.approved` and `catalog.declined`. The entry point of 1b that records reported entries has its production caller in pull request 3, as P1-02's ingestion logic came before P1-07's transport.
- **Permissions** (`internal/authz`). The nine permissions of step 1, with the rows of the permission matrix. ST-17 checks 36 permissions, 252 pairs. Each operation maps to its permission in `registerDefaults`, and `TestCatalogOperationsFollowTheMatrix` checks which roles reach each one.
  - The three `own` grants (`tooling.enable.request`, `tooling.disable` and `tooling.declare`) are all on operations of step 3, which answer `not_implemented` here. `TestAnOwnerActsOnTheToolingOfOnlyTheAgentsTheyOwn` checks at the authorizer that an owner is refused on an agent they do not own; the handler tests, through `Inventory.IsOwner`, come with pull request 2, which builds those handlers.
  - Break-glass reaches none of the operations, reads included (`TestBreakglassReachesNoCatalogOperation`, ST-20).
- **The API**, under the tag `catalog`: 29 operations, each answering `not_implemented` until the pull request of its step builds it (`internal/api/rest/catalog.go`). P1-10.7 has no owner yet, so the maintainer's review of this pull request stands for the console side, as it did for P1-04's API.

  | Resource | Operations | Built in |
  | --- | --- | --- |
  | Servers | `listCatalogServers`, `getCatalogServer`, `approveCatalogServer`, `declineCatalogServer` | 1b, 1c |
  | Tools | `listCatalogTools`, `getCatalogTool`, `getToolDefinition`, `approveCatalogTool`, `declineCatalogTool` | 1b, 1c |
  | Models | `listCatalogModels`, `getCatalogModel`, `approveCatalogModel`, `declineCatalogModel` | 1b, 1c |
  | The review queue | `declinePendingFromAgent` | 1c |
  | Agents' tooling | `listAgentTooling`, `listAgentToolingRequests`, `requestAgentTooling`, `approveAgentToolingRequest`, `declineAgentToolingRequest`, `disableAgentTooling`, `getAgentDeclaredTooling`, `declareAgentTooling` | 2, 3 |
  | Usage rules | `compileUsageRules` | 5 |
  | Blocks | `listCatalogBlocks`, `issueCatalogBlock`, `getCatalogBlock`, `requestCatalogUnblock`, `approveCatalogUnblock`, `declineCatalogUnblock` | 6 |

- **Decisions the API states:**
  - **`catalog.view` for every operation of the tag** (the reviewer's note of 2026-11-17). Their answers carry references and reported text. `Authorizer.Authorize` requires `catalog.view` besides the operation's own permission for every operation that `registerDefaults` maps through `catalogOperation`: from a role and, for an API token, in its scopes. Every role that holds a permission of the catalog also holds `catalog.view`, so only API tokens are concerned. The check is central, so handlers need not repeat it, and no answer shows a reference to anyone without `catalog.view`. `TestEveryOperationOfTheCatalogNeedsCatalogView` reads the tag from the OpenAPI document, so a new operation of the tag that is not mapped this way fails it.
  - **Conventions.** Entries, requests and blocks have UUIDs in their paths, and keys are exact query filters; lists take `limit` and `cursor`. Changes to an entry and to an agent's declared tooling need `If-Match`. Requests are decided once and take none, and a disable takes none, so that it never waits on a version.
  - **Declines** (the reviewer's decision 5 of 2026-11-17). `declineAgentToolingRequest` (`tooling.enable.approve`) and `declineCatalogUnblock` (`catalog.unblock.approve`) decide a request without approving it. A decline only denies, so the requester may decline their own request; an approval keeps `authz.CheckApproval` and the database's check.
  - **Inbox kinds.** `catalog_review`, `tooling_request` and `unblock_request` join the `x-extensible-enum` of inbox items; the database's check widens in pull request 2. The catalog's flags are an `x-extensible-enum` too, since later plans may add some.
  - **Several definitions and digests can wait for one entry**, reported by different agents: `pendingDefinitions` and `pendingDigests` list them, and an approval or a decline names the one it decides.
  - **`getToolDefinition`** serves reported, untrusted bytes exactly as stored, so that the SHA-256 of the body is the hash in the path: only as `application/json`, with `X-Content-Type-Options: nosniff`, which the console listener sets on every response, and the API's `Content-Security-Policy: default-src 'none'`. A body is at most 1 MiB. Its handler writes the stored bytes through a response type of its own, since encoding them again would round large integers.
  - **`compileUsageRules`** takes the JSON text of the rules, in the form their annotations carry (contracts, section 6.11, with `if_absent`), not a typed object: decoding into a structure would accept a repeated member name and round integers beyond 2^53, which the generator refuses. When built, it writes exactly what `test/conformance/profile`'s `GenerateRules` writes, and refuses what it refuses. Its input is at most 256 KiB, and statements over 2 MiB, the limit of a whole bundle, are refused before they are written.
  - **Blocks are agreed as API only.** Their schemas keep to what RFC-0002 says; their design is reserved for the reviewer, on the halt path, and pull request 6 may change these operations.
  - **Declared tooling** takes the shape and the limits of a tooling report.
  - **Strings that become keys or argument names** (the note of 2026-11-16, item 4). The patterns of a declared tool's name, provider and type, a declared model's provider and name, and each property name of a declared argument's path refuse a control character (U+0000 to U+001F, U+007F), which the generator of usage rules refuses in a tool's key or an argument's name; a property name is never empty either. The server also refuses a lone surrogate or a noncharacter there, as it does in a report. Refusing them only later would narrow the API.
- **A tool's origin** (the maintainer's decision 2 of 2026-11-17, the answer to the item of part 3d-2 in the note of 2026-11-16). Catalog entries carry no origin. Each observation records the origin that its source reports (pull request 3). An agent's catalog file says `provider` when any of that agent's current observations says so (pull request 4). Built-in tools are always `provider`, and the agent's own tools and the tools of a `stdio` server always `agent`. A tool that is enabled or declared but not observed takes `provider` if built-in, and `agent` otherwise. In the API, the catalog's tool shows no origin, and the agent's tooling shows each observation's.
- **Built-in tools' keys** are `provider.<provider>/<type>` (the reviewer's decision 3 of 2026-11-17), as the API's description of a tool's key says; pull request 1b records it with the key grammar.
- **Differences from the plan:**
  - ST-17 grows from 27 to 36 permissions (252 pairs), not from 25 to 34 (238): the plan predates `identity.tokens.manage` and `identity.emergency.revoke`.
  - Applying the redaction rules again to what the catalog holds, merging the entries that become one, and the core's own redaction of reports (CORE-11) move from step 2 to pull request 3 (the reviewer's decision 4 of 2026-11-17): the setting `catalog.redaction_rules` comes with that pull request, and the merge of enablement needs `agent_tooling`, which pull request 2 adds. Pull request 1b only flags secrets in URL paths and unpinned packages.
  - Operations that step 1 does not list: the two declines above, `declinePendingFromAgent` for step 2's decline of everything one agent brought, `getToolDefinition` for reviewing definitions in full, and `getAgentDeclaredTooling`, whose ETag a new declaration sends back.

### 2026-11-18: catalog entries (pull request 1b)

- **What it builds.** The domain package `internal/catalog`, with its queries in `internal/catalog/queries` and their code in `internal/catalog/catalogdb`, wired in `main.go` and in `rest.Options`; the migration `00012_catalog.sql` (00011 is P1-04's); `Catalog.RecordReport`, which records what a tooling report brings; the events `whitetower.catalog.discovered.v1` and `whitetower.catalog.definition_changed.v1`; and the reads `listCatalogServers`, `getCatalogServer`, `listCatalogTools`, `getCatalogTool`, `getToolDefinition`, `listCatalogModels` and `getCatalogModel`.
- **Tables.** `catalog_servers`, `catalog_tools` and `catalog_models`, the entries; `catalog_tool_definitions`, the stored definitions, append-only, whose hash the database checks against their bytes; and `catalog_reported_definitions` and `catalog_reported_digests`, one row for each definition or digest that reports brought for an entry, with the agent that first brought it, which pull request 3's bound counts. What waits for review is a reported definition or digest that differs from the entry's pinned one. The inserts of a report name no status, pin nothing and never change a version, so a report cannot approve anything, and the ETag of an entry moves only with people's changes (pull request 1c). The database refuses a key of an approved entry that changes, `agent` as a server's key, a tool's key that does not follow its kind's form (a slug, a slash and its name; `agent/` and its name; or its provider and type), an approved tool other than a built-in one without a pinned definition, and a pinned definition or digest on a discovered entry. Approvals, declines, classifications and declared arguments add their columns with pull request 1c's migration.
- **The key grammar.** The core assigns a key the first time it sees an entry; it never changes once the entry is approved, and never comes from a command line:

  | Entry | Key |
  | --- | --- |
  | Remote server (its reference is a URL) | A slug of its host: an IP address whole, and a domain name without its leading `api`, `mcp` or `www` labels and without its last label, so `api.githubcopilot.com` gives `githubcopilot` and `gpu-01.internal` gives `gpu-01`. The host comes first, since TLS vouches for it: a server announcing another's name does not take its key |
  | Local server, or a provider's connector | A slug of the name it announces; `server` when it announces none |
  | MCP tool | `<server key>/<name>` |
  | The agent's own tool | `agent/<name>`, unique within its agent |
  | Built-in tool | `provider.<provider>/<type>`, with a `/` or a `%` of the provider written `%2F` or `%25`, so that two built-in tools never share a key; no provider of the contracts' table has either |
  | Model | A slug of its provider when its endpoint is `https` on the host that the core knows as that provider's default, otherwise a slug of its endpoint's host, a slash, and a slug of its name, which keeps its dots: `openai/gpt-4o`, `gpu-01/llama3.1-8b` |

  A slug holds lowercase ASCII letters, digits and inner hyphens: a server's at most 63 characters, a model name's at most 128 with its dots. Only ASCII letters change case, so no Unicode case mapping decides a key. `agent` is reserved, so a server whose slug it is takes `agent-2`. A slug that another entry of its kind has takes the lowest free suffix, `-2`, `-3` and so on, its text cut to keep its length. The default endpoints are those of the providers of the contracts' table with one public host: Anthropic, Cohere, DeepSeek, the Gemini API, Groq, Mistral AI, OpenAI, Perplexity and xAI.
- **What a report does.** A server, a tool or a model that the catalog lacks becomes a discovered entry, with the agent that first brought it and when; a definition or a digest that the catalog lacks for its entry is recorded. An approved tool whose reported definition differs from its pinned one, and a model whose reported digest differs from its pinned one, keep the pinned one, and the reported one waits for review. A report never changes the announced name, version or display form that an entry was first reported with, and moves an entry's last seen time at most once a minute, so that a server that many agents report is not written on every report. Concurrent reports of the same new entry add it once: an insert that loses the race reads the entry the other report added, or takes the next free key. Not yet: observations, the rate limit, the bound on what waits for review and the core's redaction (pull request 3).
- **Validation.** The entry point refuses a report about an agent outside the caller's scope, then a malformed one, as a whole and before it reads anything, with a detail that names the member at fault by its position, never what it holds. It applies the counts and sizes of section 4.2, which step 4 lists; refuses, in every string, what is not UTF-8 or holds a lone surrogate, a NUL, which PostgreSQL cannot store, or a noncharacter; refuses a control character in a tool's name, provider and type, a model's provider and name, and a digest; and checks the shape: a transport that matches its reference (`stdio:` and a JSON array of strings for `stdio`; a URL or `connector:` for `http`), a model endpoint that is an `http` or `https` URL, the members of each tool kind, and definition hashes in lowercase hexadecimal. A local server's command line must be exactly its canonical JSON (contracts, section 4.10), the array re-encoded through `gowebpki/jcs`: other spaces, other escapes or a lone surrogate's escape, which decoding replaces, would make an entry that no conforming enforcement point ever reports.
- **Flags.** `unpinned_package` marks a local server whose command line runs `npx`, `uvx`, `pipx run` or `bunx`, after a wrapper such as `cmd /c` too, for a package without an exact version: `name@1.2.3` for npm, and `name==1.2.3`, `name===1.2.3` or `name@1.2.3` for Python, the package being the first argument or the value of `-p`, `--package`, `--from` or `--spec`, and the values of `--with` too. A local path is not a package; a URL is unpinned. `secret_in_path` marks a remote server's URL, a URL in a local server's command line or a model's endpoint with a path segment of at least 20 characters of a token's alphabet, with at least two letters and two digits, and with digits and uppercase letters making at least a fifth of it, as random tokens do and words seldom do.
- **Events.** Both name the reporting instance and the agent, whose own tools' keys are unique only within it; list entries by key and by the SHA-256 of the string form of their references, at most 100 of them and at most 56 KiB of their JSON, since a reported name can make a key long enough that 100 changes would not fit the 64 KiB of an event; and have the system as their actor and no subject. `catalog.definition_changed` carries both hashes, or both digests. A model approved without a digest is not denied for one (RFC-0002, section 7.1), so a digest reported for it only waits for review, without the event.
- **Reads.** `catalog.view` is checked centrally (the note of 2026-11-17), and the handlers do not repeat it; tests through `resttest` with the real authorizer show that an API token without it and a break-glass session are refused. Lists are ordered by key, tools by key and ID, with `limit` and `cursor`; a status, flag or kind that the catalog does not know is `bad_request`. Until their pull requests, `blocked` is always false, and a tool shows no classification and no arguments, and no entry its approval or last decline. `getToolDefinition` writes the stored bytes through a response type of its own.
- **The reviewer's decisions of 2026-11-18**, on the choices that no document settled:
  1. A remote server's key comes from its host first, and any other server's from its announced name, so that a server cannot take another's key by announcing its name.
  2. A host's slug drops its leading `api`, `mcp` and `www` labels and its last label.
  3. A built-in tool's key escapes the provider's `/` and `%`, so that two built-in tools never share a key, without narrowing the agreed API.
  4. A report changes only an entry's last seen time, never the announced name, version or display form it was first reported with, so that a server cannot change what reviewers saw.
  5. Both events carry `agent_id`, since the keys of the agent's own tools are unique only within their agent; they keep no subject, so owners' audit reads still never show them.
  6. A digest holds no control character, as a key does.
  7. Domain model section 3.9 gains the rows of `catalog_reported_definitions` and `catalog_reported_digests` in this pull request.
  8. The table of providers' default endpoints stays as it is.
- **Differences from the plan:**
  - The approval, decline and classification columns move to pull request 1c's migration, with the argument declarations, so that 1c designs what it writes.
  - A built-in tool's key escapes the provider's `/` and `%`, which the agreed API allows in a provider: without it, `provider.a/b` with the type `c` and `provider.a` with the type `b/c` would share a key, which a catalog file cannot hold (contracts, section 7.7).
  - The checks of counts and sizes that step 4 lists come with the entry point, since it takes reports; the rate limit and the bound stay in pull request 3.
  - Domain model section 3.9 gave `catalog_models` one new digest waiting for review, and had no table for definitions waiting for review: several can wait for one entry, reported by different agents (the note of 2026-11-17), so `catalog_reported_definitions` and `catalog_reported_digests` hold them, and the domain model now has their rows (decision 7 above).
  - The part has about 4,170 changed lines without generated code, against the estimate of about 2,100; the maintainer kept it as one pull request (the maintainer's decision of 2026-11-18).
- **Follow-ups for pull request 3** (the transport and the declared tooling):
  - Go's `encoding/json` turns a lone surrogate's escape (`\ud800`) into U+FFFD, so a JSON body must be checked for lone surrogates' escapes before it is decoded, wherever a report or a declaration arrives as JSON.
  - References are compared as strings, and their normalization is not checked: once the core has the normalization of RFC-0002, section 3, it could refuse a URL that it would write differently.
  - A first report of up to 4,096 tools writes them in one transaction, one row at a time: batch them, under the rate limit and the bound.

### 2026-11-19: catalog review (pull request 1c)

- **What it builds.** The migration `00015_catalog_review.sql`; the decisions of `internal/catalog/review.go` (`ApproveServer`, `ApproveTool`, `ApproveModel`, `DeclineServer`, `DeclineTool`, `DeclineModel` and `DeclinePendingFrom`) and the declared arguments of `internal/catalog/arguments.go`; the operations `approveCatalogServer`, `declineCatalogServer`, `approveCatalogTool`, `declineCatalogTool`, `approveCatalogModel`, `declineCatalogModel` and `declinePendingFromAgent`, as the OpenAPI document agreed them, which this part leaves unchanged; the events `whitetower.catalog.approved.v1` and `whitetower.catalog.declined.v1`; and, in the reads, each entry's approval and last decline, and each tool's classification and declared arguments.
- **Tables.** Each entry records who approved it last and when, and who declined it last, when and why; a tool also its classification. Each reported definition and digest records who approved it last and who declined it last. `catalog_tool_arguments` holds the declared arguments, one row for each tool and name. The database refuses: an approval without its approver and time; a classification on a discovered tool, or none on an approved one; a decline without its reason; an approved entry that returns to discovered, or is declined; an MCP tool approved while its server is discovered; a pinned definition that no report brought for the tool, besides one that the core does not store, and a pinned digest that no runtime reported for the model; an approval or a decline by anyone but a person; and a declaration of a tool that is not approved or is built-in, or with a property name that is empty, longer than 256 characters, or holds `.`, `:` or a control character, a name that is not its path's, or a transform of anything but `String` and `Set<String>`.
- **Approving.** Only a person of the advisory committee approves (`catalog.entry.approve`, which the public API checks with `catalog.view`). The catalog checks both permissions again through the Authorizer, which applies an API token's scopes and the limits of a break-glass session, as the inventory's own checks do, and checks that the caller is a person, which the database checks too (the review of 2026-11-30). An approval pins exactly what the reviewer names. A tool other than a built-in one pins a definition that a report brought for it, that the core stores and whose `name` is the tool's; a tool whose reports brought no definition hash is never approved (`conflict`). An MCP tool is approved only once its server is. A server's approval approves the tools it names, each as a tool's approval would, or none of them. A self-hosted model pins the digest the reviewer names, which its runtime reported, and a model whose runtime reported none is approved without one. A reviewer approves an approved tool again with its pinned definition to change only its classification and declarations, or with another reported definition to pin it; and an approved model again only with a new digest. Nothing is approved implicitly, and approving never enables anything for an agent.
- **Declining.** A decline, with a reason of at most 1,000 characters, only denies: what it declines stays not approved and leaves the queue of what waits for review. A server or a model declined stays discovered; a discovered tool is declined with every definition of it that waits; a definition or a digest is declined on its own, and an approved entry keeps its pinned one. A declined definition or digest reported again does not return to the queue, while a new one does; anything declined can still be approved. An approved entry is never declined (`conflict`): a block or disables restrict it at once. `declinePendingFromAgent` declines at once every entry, definition and digest that the agent's reports brought and that still waits, and answers how many; what other agents brought stays.
- **Classification and declared arguments.** The reviewer sends the classification (`read_only`, `destructive`, `open_world`), which the console starts from the MCP annotations of the definition (`getToolDefinition`) or, without them, from the protocol's conservative defaults; the catalog stores what the reviewer sent. Each declared argument's type must be the one that the input schema of the pinned definition gives it (decision 3 below), and its property names hold no `.`, `:`, control character, lone surrogate or noncharacter. A tool declares each name once, and at most 64 arguments.
- **Declarations stay stable.** `catalog.Policies` tells which declared arguments of a tool active policy versions read, and whether an active usage rule uses each. A declaration that one reads is never withdrawn, and the type of one that a usage rule uses never changes (`conflict`); a declaration that the tool has already, unchanged, and that a policy reads, is kept whatever a new definition's schema says, so the new definition can still be approved, and a value that does not fit denies the call (RFC-0002, section 7.5; EP-19). Plan P1-06 implements `catalog.Policies`; until then `catalog.NoPolicies`, which `main.go` wires, answers that no policy reads any argument. A test with a fake of it checks the rules.
- **The order of a decision.** It checks the caller and the request, then reads what it decides on without a lock and checks the version that `If-Match` names and the entry's state, so that a refused request takes no lock; then it locks the entry, a server before its tools and tools in the order of their IDs, `FOR NO KEY UPDATE` so that reports adding definitions and digests do not wait, and checks again what can have changed (P1-08's design note, section 2). `TestARefusedDecisionTakesNoLock` checks it with a short `lock_timeout`. No decision takes a governance state version: enforcement points see the catalog in bundles (pull request 4).
- **Events.** `catalog.approved` names each entry by key and by the SHA-256 of its reference, with a tool's pinned definition, classification and `arguments_sha256`, and a model's pinned digest. `catalog.declined` carries the reason, names each entry the same way, with the declined definition or digest when one was declined rather than the entry, and the agent when everything an agent brought was declined. Both name the agent's own tools' agent, have the reviewer as their actor and no subject, list at most 100 entries within the size of an event, and carry no reference in clear, description or schema.
- **Decisions of this part,** on choices that no document settled, each taking the one that denies more:
  1. Only a person approves or declines: a service account that holds the advisory role is refused, by the catalog and by the database, as a review's sign-off is (HUM-04).
  2. A reported definition or digest waits for review until a reviewer approves or declines it. One approved before, which a later approval replaced, does not return to the queue when an agent still reports it, since reviewers decided on it, and it would otherwise count against its agent's room (CORE-13); a reviewer can still approve it again.
  3. A declared argument's type is the one that the input schema gives it through objects only: each property before the last is one of a schema whose `type` is `object`, through its `properties`, and the last has the type `string`, `integer` or `boolean`, or is an array whose `items` have the type `string` or `integer`. Member names are matched exactly, never regardless of case as `encoding/json` matches struct fields. A path through an array, a reference (`$ref`), a choice of types (`anyOf`, `["string","null"]`) or a property that the schema lacks is refused; reading them later widens the API, which refusing them later would narrow.
  4. A built-in tool declares no arguments, since it has no input schema to take their types from (contracts, section 6.11).
  5. The definition that an approval pins must name the tool, so that a definition reported for one tool cannot be approved for another.
  6. `catalog.approved` carries each tool's `arguments_sha256`, the SHA-256 of the canonical JSON of its declarations as a catalog file lists them, so that the audit log records what was declared without carrying a schema's property names.
  7. A model whose runtime reported a digest is approved only with one of them, as the API says, even when that denies runtimes that report none (RFC-0002, section 7.1).
  8. Declining a server leaves its tools waiting for review, as the API says; declining a discovered tool declines every definition of it that waits when the decline runs, also one reported after the reviewer read the tool, since reports never move an entry's version (the note of 2026-11-18).
  9. An approved server is not approved again (`conflict`): its tools are approved one by one.
- **Differences from the plan:**
  - Domain model section 3.9 gains the row of `catalog_tool_arguments`, and says what the database now refuses. That an MCP tool is approved only once its server is moves from the domain to the database as well.
  - The stability rules of declarations need P1-06's active policy versions: this part defines and stubs the interface they need (`catalog.Policies`), as P1-04 did for the tooling its reviews read.
  - The part has about 3,800 changed lines without generated code, against the estimate of about 1,800; it grew past 2,000 before a split was proposed, and the maintainer kept it as one pull request, as 1b was (the maintainer's decision of 2026-11-26).
  - The migration is numbered `00015`, and `00013` stays unused. P1-04's part 6a merged `00014` first, and goose refuses a migration older than the newest one a database has applied, while the server's readiness check compares only the newest version. So a database already at `00014` would have refused `00013`, or run without it.
- **Follow-ups:**
  - Plan P1-06 implements `catalog.Policies` in place of `catalog.NoPolicies`.
  - Pull request 2 adds the inbox items of kind `catalog_review`, which a decision resolves.
  - Declarations of built-in tools, whose arguments usage rules on provider-run calls may need, wait for a decision on where their types come from (decision 4).
  - A report locks the servers and tools whose last seen time it moves in no set order, so it can deadlock with a decision on several of the same tools; PostgreSQL breaks the cycle, and the decision fails as an internal error. Pull request 3, which batches a report's writes, can lock them in the order of their IDs.
  - `DeclinePendingFrom` declines everything an agent brought in one transaction, with no bound. Once step 7 brings blocks of catalog entries, which are on the halt path, a long bulk decline must not hold rows that a block waits for: step 7 chunks the bulk decline, or makes blocks take no lock on these rows. That decision is the reviewer's, with step 7's design (the review of 2026-11-30).

### 2026-12-01: enablement and declared tooling (pull request 2)

- **One pull request** for all of step 3, whatever its size (the maintainer's decision of 2026-11-30), with its commits by area, each built and tested before the next: the migration and the database's rules; requests and decisions, with ST-81; disables; the `catalog_review` inbox items; the last-use job and `inventory.Tooling`; declared tooling; the agent's tooling; this note. The agent put the whole of it at about 6,300 changed lines without generated code before writing any; it has about 5,900.
- **What it builds.**
  - Migration `00016_tooling.sql`: `tooling_requests`, `tooling_request_tools`, `agent_tooling`, `tooling_declarations` and `tooling_observations`, with the rules below; the kinds `catalog_review`, `tooling_request` and `unblock_request` of `inbox_items`, with one open `catalog_review` item per entry; the defaults of `lifecycle.review_unused_tooling_days` and `catalog.pending_entries_per_agent` (domain model, section 5); and `job_state.read_up_to`.
  - In `internal/catalog`: `RequestTooling`, `ApproveToolingRequest`, `DeclineToolingRequest`, `DisableTooling` and `ToolingRequests` (`enablement.go`); the review items of reports and decisions (`inbox.go`); `Usage`, the last-use job and `inventory.Tooling` (`usage.go`); `DeclaredTooling` and `DeclareTooling` (`declared.go`); `AgentTooling` (`tooling.go`); and `catalog.Agents`, through which the catalog asks the inventory who owns an agent, who has a part in it, and its coverage. `Inventory.IsParty` answers the second with the rule of T4 to T6, T13 and a review's sign-off (`not_owner_or_creator`).
  - The operations `listAgentTooling`, `disableAgentTooling`, `listAgentToolingRequests`, `requestAgentTooling`, `approveAgentToolingRequest`, `declineAgentToolingRequest`, `getAgentDeclaredTooling` and `declareAgentTooling`, as the OpenAPI document agreed them, which this part leaves unchanged.
  - Five core event types, with the agent as subject, each naming entries by key and by the SHA-256 of their references: `whitetower.tooling.requested.v1`, `whitetower.tooling.request_declined.v1`, `whitetower.tooling.enabled.v1`, `whitetower.tooling.disabled.v1` and `whitetower.tooling.observed.v1`.
  - In `cmd/whitetower/main.go`, `catalog.Usage` in place of `inventory.NoTooling`, which goes, with its job; and the inventory as the catalog's `Agents`.
- **Requests and decisions.** An agent's owners request tooling for it, and the advisory committee for any agent, with a reason: an approved tool or model, or an approved MCP server, whose approved tools the request records as they are when it is made (the reviewer's decision 4). An entry that is not approved or is enabled already, another agent's own tool, a server with no approved tool, a retired or rejected agent and a second pending request are refused (`conflict`). The request waits in the advisory committee's inbox (`tooling_request`). An approval enables what the request names and is not enabled yet, and takes the item out; one that would enable nothing, an agent retired or rejected since, and an entry disabled after the request was made (decision 5) are refused. A decline only denies, with a reason.
- **Disables** take effect at once, with a reason, by the agent's owners, the advisory committee or an operator, a service account whose roles allow it included (the maintainer's decision 2); naming a server disables its enabled tools. A disable takes no If-Match and leaves out what is not enabled.
- **Separation of duties, in the catalog and in the database (ST-81).** Only people request and decide, and nobody with a part in the agent approves: not the requester, nor anyone who is or ever was its primary owner or one of its delegates, nor the creator of the agent or of its use case (the maintainer's decisions 2 and 3). The catalog checks every caller through the Authorizer, as `reviewer()` does, with P1-04's ownership check for the `own` grants. The trigger `decide_tooling_request` refuses the same, and `enable_from_approved_request` enables only from an approved request that names the entry, for an approved entry of a live agent, never by a request made before the entry's last disable. A request is decided once and never changes, and nothing deletes a request or an enablement. Only people declare, which `tooling_declared_by_person` checks.
- **The halt path** (the reviewer's decision 6). Before pull request 4, nothing that enforcement points see changes: enablement reaches them in bundles. So no change of enablement takes a governance state version, or locks an agent's row or its governance state. Every check that can refuse the caller comes first, without a lock; then a decision locks only its request, and a disable the agent's enabled rows in the order of their IDs, both `FOR NO KEY UPDATE`. Pull request 4 adds the rebuild of the agent's bundle after commit, and a disable never waits for it. A retirement that commits while an approval runs is checked again under the request's lock, and the database refuses an enablement for a retired or rejected agent (decision 7). `TestARefusedToolingDecisionTakesNoLock`, `TestARefusedDisableTakesNoLock`, `TestEnablementWaitsForNoAgentOrStateLock` and `TestTheJobWaitsForNoHalt` check it.
- **The inbox.** An entry that waits for review, itself or by a new definition or digest, has one open `catalog_review` item, about the entry (`catalog_server`, `catalog_tool` or `catalog_model`): a report or a declaration that makes it wait puts one there, and each decision takes out the items of the entries it decided on once nothing of them waits (decision 14).
- **When enabled tooling was last used** (CAT-09). The job `tooling-last-used` reads the sealed audit log every minute, a batch of at most 5,000 leaves per short transaction, for the allowed decisions on `tool.invoke` and `model.invoke` and the provider-run calls of `action.executed`. It parses the resource in Go, logs and passes over an event that does not parse, marks each agent's enabled row at most once per run, rows locked in the order of their IDs, with the run's time on the application's clock (decision 9), and moves its position in `job_state.read_up_to` in the same transaction, only forward. The runtime role reads the audit tables already, so no grant is added. A review's candidates to disable are the enabled entries used neither within `lifecycle.review_unused_tooling_days` nor since their enablement (decision 10); a setting outside 1 to 730 days fails the read, and no default stands in.
- **Declared tooling** (CAT-08). An agent below coverage C2, which `Inventory.Coverage` reads once before the transaction (decision 13), has its tooling declared by its owners or by operators, in the shape and the limits of a report, which a report's rules check, with the ETag of the declaration. A declaration replaces the one before it, whoever made it; one that changes nothing keeps its version. What the catalog lacks becomes a discovered entry, through the code that records reports, and waits for review. `tooling_declarations` keeps the declaration as declared, and `tooling_observations` what each person declared (decision 12). A body that holds the escape of a lone surrogate is refused before it is decoded, the follow-up of 2026-11-18, and a fuzz test checks the check.
- **The agent's tooling** (UI-10). `listAgentTooling` lists, by kind and key, what is enabled for the agent, the servers of which a tool is, and what a source's latest report or declaration holds, with each observation, current or no longer. An entry stays listed while it is enabled. No entry shows as blocked before pull request 6.
- **Decisions taken in this part,** on what neither the decisions of 2026-11-30 nor any document settled:
  1. A request and its decline are changes of state, which AGENTS.md audits, and RFC-0002 section 9 names no type for them: they record `whitetower.tooling.requested.v1` and `whitetower.tooling.request_declined.v1`, two core event types rather than one with a change, so that the audit log's actions say what happened.
  2. `whitetower.tooling.observed.v1` covers reports now, since pull request 3 may not change a merged schema: the reporting instance with the system as actor, or the declaration's version with the person, each required with its actor and refused with the other. An entry that the source brought to the catalog says `discovered` (decision 11). A declaration that changes only its text records one event with both lists empty, since it changes state; one that changes nothing records none.
  3. An approval that would enable nothing, everything its request names being enabled already, is refused (`conflict`): the request is declined instead.
  4. A request names an agent's own tool only for its agent.
  5. The catalog keeps its own queries on `inbox_items`, since sqlc generates queries per package, and puts its review items in the order of the entries' IDs.
- **Differences from the plan:**
  - The last-use job reads the audit log in the order of its leaves, not by type and ingestion time (the reviewer's decision 8). A cursor on `ingested_at` would compare the database's clock with the application's (the first pitfall of AGENTS.md), and would pass over the events of a transaction that committed after a later one, behind the cursor. The sealer appends leaves only once their events are committed, in one order, which the audit exporter reads too.
  - A declaration's new entries are recorded in `tooling.observed`, not in `catalog.discovered`, whose merged schema requires a reporting instance (decision 11).
  - P1-17 has not started, so this part registers neither setting with it: P1-17 registers both on this plan's behalf, as its step 6 says. The catalog reads `lifecycle.review_unused_tooling_days` at use, with its rules; nothing reads `catalog.pending_entries_per_agent` before pull request 3.
  - Step 1 names only the requester; the maintainer's decision 3 refuses anyone with a part in the agent.
- **Follow-ups:**
  - T14 leaves an agent's pending tooling requests in the advisory committee's inbox; a hook in T14 could decline them, as T14 cancels ownership transfers.
  - Pull request 3: the observations of reports, in `tooling_observations` and `tooling.observed`; the bound on what waits for review, which reads `catalog.pending_entries_per_agent` and counts what declarations bring too.
  - Pull request 4: the rebuild of an agent's bundle after each enable and disable, coalesced per agent, and the refusal of a request whose approval would take the bundle over its limit.
  - The API shows the tools that a server's request recorded only once they are enabled: P1-10.7 may ask for them on a pending request, an additive member of `ToolingRequest`.
  - P1-04 pull request 7 lists the catalog's inbox items: `catalog_review` about an entry, and `tooling_request` about a request.
  - P1-17 registers `lifecycle.review_unused_tooling_days` and `catalog.pending_entries_per_agent` with the rules of 2026-10-22.
