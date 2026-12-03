# P1-04: Inventory and lifecycle

| | |
| --- | --- |
| **Phase** | 1 Core MVP |
| **Status** | Done (12 of 12 pull requests; see [progress notes](#progress-notes)) |
| **Size** | L |
| **Depends on** | P1-03 (and the P1-02 writer); the first pull request of P1-07.1 for pull requests 4 to 8 |
| **Unblocks** | P1-05, P1-06, P1-08, P1-10.2, P1-16 (steps 1 to 4) |
| **Requirements** | INV-01 to INV-10, API-01 to API-03; backend of UI-02 (except its MCP and tools, which P1-16 serves), UI-03 and UI-09; the review's part of CAT-09 |
| **Decisions** | ADR-0005, [RFC-0002](../../rfcs/0002-mcp-servers-tools-and-models.md) (section 10) |

## Goal

The registry of every agent, in-house or third-party, each with an accountable owner and a use case, moving through a lifecycle whose rules are enforced by the system. Periodic reviews come due, and agents whose owner leaves or whose review lapses are suspended automatically.

## Scope

**In:** agents, ownership, use cases, the lifecycle engine, reviews, the lifecycle guard job, coverage levels, search and export, the inbox and notifications, bulk import.

**Out:** credentials (P1-05); policies (P1-06; this plan defines the interface it uses to check "approved agent-specific policy"); halts (P1-08); the agents' MCP servers, tools and models: the catalog, enablement and declared tooling (P1-16; this plan defines the interface its reviews use to list an agent's enabled tooling and when each entry was last used); screens (P1-10.2).

## Deliverables

- `internal/inventory` with its OpenAPI operations.
- The lifecycle engine, generated or driven from the machine-readable table of P0-02.
- The lifecycle guard job.
- Property tests of the state machine.

## Steps

### 1. API first

Write the OpenAPI operations for agents, ownership, use cases, transitions, reviews (with the unused tooling of step 6), instances (read-only here), the inbox and export. Review them with whoever builds P1-10.2 before implementing.

**Done when:** the operations are merged, the generated clients compile, and the console side has agreed to them.

### 2. Agents

- Create a proposal (the caller becomes the owner and needs the owner role), read, and update metadata with ETag and If-Match.
- Validate the mandatory fields of INV-01, and manage labels.
- Third-party agents without runtime integration (INV-07) are registered with `kind=third_party` and coverage C0. Their owners and operators can declare their tooling in the catalog (CAT-08, P1-16); nothing enforces it.

**Done when:** create, read and update pass validation and permission tests.

### 3. Ownership

- One primary owner and any number of delegates, with history.
- Operators and the advisory committee can reassign ownership directly. A transfer started by the owner needs the new owner to accept it.
- The new owner must be an active principal. The invariant "exactly one primary owner" is enforced by the database.

**Done when:** every path of a transfer is tested, including acceptance by the new owner and an inactive target.

### 4. Use cases

- Owners create and edit use cases. The advisory committee validates or rejects them, or requests changes, never on their own proposals.
- A use case records its conditions and notes, and can justify several agents.

**Done when:** use case transitions are tested with separation of duties.

### 5. Lifecycle engine (subplan candidate)

- A single endpoint, `POST /api/v1/agents/{id}/transitions` with `{action, comment}`, driven by the P0-02 table.
- **Guards:** roles and separation of duties; the `active` invariant (active owner, validated use case, approved agent-specific policy through an interface that P1-06 implements, stubbed until then); a declared harness.
- **Side effects:** audit events, a governance state version bump (through an interface that P1-07 implements), notifications.
- **Suspension** remembers the previous state for reinstatement.
- **Tooling.** Enabling the agent's MCP servers, tools and models (P1-16) is part of "policy and harness assignment", between `validated` and `ready` (RFC-0002, section 10): while the agent is `validated`, its enforcement point runs with non-production credentials and reports the agent's tooling, and the owner requests enabling it. It is not a guard of T7 or T9: agents without an enforcement point (C0 and C1) have nothing to enable and must still be able to become active (INV-07), and an agent with nothing enabled is denied every tool and model call anyway.

**Done when:** property tests run at least 10,000 random sequences of transitions and never violate an invariant.

### 6. Reviews

- A review is scheduled at activation, with a due date set by the risk tier.
- Reminders go out 30, 7 and 1 days before (configurable).
- Completing a review records the owner's attestation: the agent is still needed, the owner is still right, the data categories are unchanged or updated, the policy is still adequate, and the enabled tooling is still needed.
- The review lists, as candidates to disable (CAT-09), the enabled tooling that the agent has not used within `lifecycle.review_unused_tooling_days` (90 days by default). The list comes through an interface defined here, which P1-16 implements from `agent_tooling.last_used_at`; it is empty until P1-16 lands. Disabling stays P1-16's action, and the attestation records which of these entries the owner keeps.
- High and critical risk agents also need advisory sign-off.

**Done when:** reviews can be scheduled, reminded and completed, with sign-off where required, and list the enabled tooling unused within the period (tests with a fake clock).

### 7. Lifecycle guard job

A leader-elected job that is idempotent and audits every action with its reason. It:

- suspends agents whose owner became inactive (from P1-03 events and a periodic sweep), and notifies advisory and operators;
- suspends agents whose review is overdue beyond the grace period;
- sends the review reminders.

**Done when:** deactivating an owner or letting a review lapse suspends the agent within one job interval (fake clock tests and an end-to-end test).

### 8. Coverage levels (Should)

Compute C0 to C3 per agent:

- **C1:** an active credential used recently.
- **C2:** an instance with an active EP and decision events within the period.
- **C3:** a halt or drill within the period for which the agent had at least one expected pair of instance and agent, each acknowledged within the maximum of its target (NFR-03 for an enforcement point, NFR-23 for a runtime-control module). It is read per agent through an interface that P1-08 implements ([design note](P1-08-kill-switch.md#progress-notes), section 7); until then, no agent reaches C3.

Compute on read, or keep a table refreshed by a job if reads get expensive. Other domains read the level through the same function: P1-16 accepts declared tooling only for agents below C2 (CAT-08).

**Done when:** each level is reached and lost in tests.

### 9. Search, filter and export (Should)

- Filters on state, owner, risk tier, environment, coverage and labels.
- Text search on name and description (PostgreSQL trigram or full-text).
- Streamed CSV and JSON export that respects permissions.

**Done when:** filters and export are covered by tests with a few thousand agents.

### 10. Inbox and notifications (Should)

An inbox per principal for pending approvals and reviews due, at `/api/v1/inbox` (UI-09). Optionally, email through SMTP (Could) and outgoing webhooks (API-05, Could). Item kinds are open to later plans: P1-16 adds catalog entries and definitions waiting for review, requests to enable tooling and requests to unblock, with the migration of its pull request 2 (its step 3), which widens the check on `inbox_items.kind`.

**Done when:** each pending item appears in the right inboxes and disappears when handled.

### 11. Bulk import (Could)

A YAML format for agents (with references to use cases and owners by email), a dry-run mode, and idempotent upserts keyed on the slug. Every import is audited.

**Done when:** importing the same file twice changes nothing the second time.

### 12. Tests

- API tests per endpoint, including the permission negatives.
- Property tests of the state machine.
- Job tests with a fake clock.
- Separation-of-duties tests.
- Export tests.
- Reviews that list unused enabled tooling, against a stub of P1-16's interface (fake clock).

**Done when:** all run in CI.

## Acceptance criteria

- Every transition of the lifecycle specification is implemented with its guards, and the property tests never find a violated invariant.
- Automatic suspension happens within one job interval after an owner is deactivated or a review lapses past its grace period.
- A third-party agent can be registered at coverage C0 and appears in the inventory.
- The OpenAPI document is updated, the generated clients compile, and the console side has agreed to the API.
- A review lists the enabled tooling that the agent has not used within `lifecycle.review_unused_tooling_days`, through the interface P1-16 implements (CAT-09).
- The security tests assigned to this plan in the [security test catalog](../../security/security-tests.md#p1-04-inventory-and-lifecycle) pass: ST-23, ST-24, ST-90 and ST-91.

## Risks and open questions

| Risk or question | Mitigation or owner |
| --- | --- |
| Lifecycle rules too rigid for the pilot organization | Intervals and grace periods are configurable; the pilot feeds changes back through the requirements |
| Circular dependency with P1-06 (activation needs an approved policy) | Interface defined here, stubbed until P1-06 lands |
| Circular dependency with P1-16 (reviews list unused tooling; P1-16 needs agents and their coverage levels) | Interfaces defined here, stubbed until P1-16 lands, as for P1-06 |
| Notification fatigue | Reminders are configurable, and the inbox groups items |

## Notes for implementers

- Generate the transition guards and the lifecycle documentation from the same table, so they never diverge.
- Treat "system" as an explicit actor in audit events for everything the guard job does.
- The attestation is a JSON object (`reviews.attestation`), so recording the tooling the owner keeps needs no migration.
- Keep the text search simple (trigram); a search engine is not justified at MVP scale.

## Progress notes

The plan lands in ten pull requests, the fourth in three parts (the maintainer's decision of 2026-11-12), the fifth in two (the maintainer's decision of 2026-11-17) and the sixth in two (the review of 2026-11-26). The first agrees on the whole API before anything is built (step 1), so that the console and the CLI can work against it; the second brings the agents and their API, which P1-06 and P1-16 wait for. Each pull request brings the tests of its steps (step 12).

| Pull request | Steps | Status |
| --- | --- | --- |
| 1. API | 1; the permission `agent.ownership.reassign` | Done |
| 2. Use cases and agents | 2, 4; the data categories; the ownership check that P1-16 reuses; each new agent's governance state, through P1-07's interface, stubbed | Done |
| 3. Ownership | 3; the inbox items of transfers | Done |
| 4a. Lifecycle engine: the proposal phase | 5 for T2 to T6, with `transitionAgent` and `listAgentTransitions`; the check of the engine's table against `agent-lifecycle.yaml`; ST-23 for their guards; a token without the action's scope is refused (ST-19); separation of duties over past assignments; `service_account` in `lifecycle_transitions.actor_type`; the advisory committee's inbox item of a submitted proposal; a rejection cancels the pending ownership transfer | Done |
| 4b. Lifecycle engine: into and out of service | 5 for T9, T10, T13 and T14, through P1-06's interface, stubbed: no agent policy is active; `getAgentActions`; the property tests, 10,000 sequences on the decision core and about 200 on PostgreSQL; ST-23 for activation without the invariant; service accounts take only T10, which the lifecycle says beside "People decide on proposals"; T14 cancels the pending ownership transfer and takes the proposal out of the advisory committee's inbox | Done |
| 4c. Lifecycle engine: the transitions White Tower makes | 5 for T7, T8, T11 and T12: the entry point for the transitions White Tower makes, where T12 skips drills, and T7 when an edit declares a harness; the active selector halts in every write of the state record, through P1-08's interface, stubbed; the shared form of the selector halts' advisory lock, with the key of `internal/govstate`, taken first in T1 and `editAgent`; `state_version` in `whitetower.agent.updated.v1` when a change concerns what enforcement points see ([design note](P1-08-kill-switch.md#progress-notes), sections 8, 13 and 14) | Done |
| 5a. Reviews | 6, through P1-16's interface, stubbed; the sign-off's separation of duties in the inventory and in the database; the advisory committee's inbox item of a review that waits for its sign-off | Done |
| 5b. The lifecycle guard job | 7, one agent per transaction; the reminders and their inbox items, in the owner's inbox and, past the due date, the advisory committee's | Done |
| 6a. Coverage and instances | 8, through P1-08's interface for C3, stubbed: no agent reaches C3; `listAgentInstances`; the setting `inventory.coverage_period_days` and the table `instance_agent_decisions` (migration `00014`) | Done |
| 6b. Search and export | 9; ST-24, with cells that start after a `;`, with a tab or a carriage return, or after spaces; the filters of `listUseCases`; the bounds of searches and exports; the audit event of an export, `whitetower.inventory.exported.v1` (the maintainer's decision of 2026-12-01) | Done |
| 7. Inbox and notifications | 10; the dismissal of items that ask for no action, each member their own copy (P1-17 step 4, DC-4); the notices of T4 to T6 and T11; DC-4's notice of a grant of an approval role; ST-90; `inbox_items.agent_id` and `inbox_dismissals` (migration `00017`) | Done |
| 8. Bulk import | 11, with its operation; one agent per transaction, within the design note's "at most 100"; one import at a time; the shared form of the selector halts' advisory lock where `Propose` and `Edit` take it; the audit event of an import, `whitetower.inventory.imported.v1`; ST-91 | Done |

### 2026-10-19: API (PR 1)

- `api/openapi/openapi.yaml` holds the 29 operations of the plan, under the tags `inventory` and `inbox`:

  | Resource | Operations |
  | --- | --- |
  | Agents | `listAgents`, `proposeAgent` (T1), `getAgent`, `editAgent`, `exportAgents`, `listDataCategories` |
  | Lifecycle | `getAgentActions`, `transitionAgent`, `listAgentTransitions` |
  | Owners | `listAgentOwners`, `reassignAgentOwner`, `addAgentDelegate`, `removeAgentDelegate`, `requestOwnershipTransfer`, `cancelOwnershipTransfer`, `acceptOwnershipTransfer`, `declineOwnershipTransfer` |
  | Use cases | `listUseCases`, `createUseCase`, `getUseCase`, `editUseCase`, `listUseCaseDecisions` |
  | Reviews | `listAgentReviews`, `listReviews`, `getReview`, `completeReview`, `signOffReview` |
  | Instances and the inbox | `listAgentInstances`, `listInboxItems` |

- The conventions of `docs/reference/api-errors.md` and `internal/api/rest/page.go`, written down as shared components:
  - lists are objects with a named array and `nextCursor`, and take `limit` (50 by default, 200 at most) and `cursor`;
  - agents, use cases and reviews return their `ETag`, and their changes need `If-Match`, transitions included. The header is declared optional, and the handler refuses a change without it with `precondition_required`: a required header would be refused before authentication, and `TestEveryOperationIsGuarded` expects 401 and 403. Delegates and ownership transfers act on rows of their own, guarded by their state (one pending transfer per agent), and take no `If-Match`, as `revokeToken` takes none; they change the agent's ETag;
  - the filters of INV-09 are shared by `listAgents` and `exportAgents`.
- The server answers every new operation with `not_implemented` (501) until the pull request of its step builds it (`internal/api/rest/inventory.go`). `TestAgreedOperationsAnswerNotImplementedUntilBuilt` lists the operations not built yet: each pull request removes the ones it builds.
- Two problem codes: `not_implemented` for those answers, and `conflict` (409) for the refusals that come from state, such as a guard that does not hold. P1-16 reuses `conflict`.
- Step 1 asks the console side to agree to the API. P1-10.2 has no owner yet, so the maintainer's review of this pull request stands for it; P1-10.2 can still ask for additive changes, which oasdiff accepts.
- Authorization (`internal/authz`):
  - Every operation maps to a permission. `TestEveryOperationHasAPermission` checks that no operation of the document lacks one, since the authorizer refuses an operation it does not know to everyone. The placeholders `activateAgent`, `suspendAgent`, `reinstateAgent`, `retireAgent` and `validateUsecase`, which `transitionAgent` replaces, are gone.
  - The new permission `agent.ownership.reassign` (advisory and operators, all), and its row in the permission matrix of the requirements: the maintainer's decision of 2026-10-19. ST-17 now checks 25 permissions, 175 pairs.
  - The actions that have no row in the matrix reuse the permissions that fit them: submitting and withdrawing a proposal need `agent.propose`, as the agent's primary owner or a delegate; owners create and edit use cases (`agent.propose`); delegates and transfers need `agent.metadata.edit`; accepting a transfer needs the owner role (`agent.propose`), declining it nothing more than `identity.me.read`; the inbox needs `identity.me.read`, and the export and the data categories `inventory.view`.
  - `transitionAgent` maps to `inventory.view`, and each action needs its own permission too. The lifecycle engine (step 5) checks it with `Authorize`, the action's permission as the operation and `ContextWithRelationship`, never with `AuthorizeResource` or `EffectiveGrant`, which ignore a token's scopes. An API token therefore needs both scopes.
  - `transitionAgent` and `declineOwnershipTransfer` change state under a permission that only reads, so the authorizer refuses them to break-glass sessions, as it refuses token creation. `TestBreakglassCallsNoOperationThatChangesState` checks every operation of the document that is not a read, so that a new one cannot slip through (ST-20).
- Decisions for the steps to come, which the API's descriptions state:
  - **Use cases are final once validated or rejected** (the maintainer's decision of 2026-10-19). `submit`, `withdraw`, `request_changes`, `reject` and `validate` change a use case only while it is neither validated nor rejected. A validated or rejected use case never changes, because the agents it justifies rely on it: a later decision is recorded with its agent, and only the agent changes state. While an agent's use case is rejected, `submit` and `validate` are refused, through the new guard `use_case_not_rejected`, and its owner links another use case while the agent is a draft. A use case cannot be edited while an agent it justifies waits for a decision, so that the committee decides on what it read. `docs/architecture/lifecycle.md`, `agent-lifecycle.yaml` and the domain model say so.
  - **Validating needs a comment** (the maintainer's decision of 2026-10-19): every use case decision stores one in the database, so T6 gains the guard `comment_given` in the lifecycle documents.
  - **People decide** (the maintainer's decision of 2026-10-19): the decisions on a proposal and the sign-offs of reviews are refused to service accounts (HUM-04), which the lifecycle documents now say.
  - **The console explains disabled actions** (P1-10, UX principles) with `getAgentActions`: the actions that the agent's state allows, whether the caller may take each one, and what refuses it, as `permission`, `not_owner_or_creator` or the name of a guard of `agent-lifecycle.yaml`. A refused transition answers `conflict` and names its guard; a missing comment is `bad_request`.
  - **Growing value sets use `x-extensible-enum`**, not `enum`: the kinds of inbox items, which P1-16 extends, and what refuses an action. oasdiff 1.32.1, which CI runs, refuses a new value of a response enum as a breaking change. The descriptions list the known values, since the generated code does not.
  - **People appear with their display name** (`PrincipalRef`) wherever a resource names one, because the API has no principal directory yet. `exportAgents` leaves names out on request (`pseudonymize`, NFR-20).
  - **Edits.** The slug and the kind never change, the use case only while the agent is a draft, and never to a rejected one. A retired or rejected agent no longer changes. A harness can be replaced but not removed, so only a policy can take an agent back from `ready` (T8). An edit that would leave neither a vendor nor a framework is refused.
  - **Delegates and new owners need the owner role,** through which they act for the agent; a transfer offered to anyone else is refused.
  - **Reviews.** The attestation states the five facts of step 6, which must all hold, and names the candidates to disable that the owner keeps. The candidates are tooling, which the user role and break-glass sessions may not see (permission matrix): they are left out for them, and from lists. Pull request 5 builds the sign-off check from the review's `signoffRequired`, which the setting `lifecycle.review_signoff_risk_tiers` sets, not from the fixed tiers of the `sign_off` scope.
  - **Export.** CSV with fixed columns, which the operation lists, or a JSON array of agents; not paged, as step 9 streams it. A cell, or a part of one after a `;`, that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading `'`: spreadsheets in locales whose list separator is `;` would otherwise run it. T-09 and ST-24 name only the first four characters.
- Differences from the plan: the bulk import's operation comes with step 11 (pull request 8), as step 1 does not list it; instances are read in pull request 6, with coverage, which reads the same tables; the data categories get an operation of their own, which the proposal and use case forms need.
- Open questions for the next pull requests:
  - Owner pickers need a principal directory, which P1-03's deliverables name but no operation serves.
  - Who triggers T7 and T8 when an agent-specific policy is activated or retired: P1-06 needs an entry point of the lifecycle engine, which its plan does not mention.
  - What the activation guard answers before P1-06 lands: refusing keeps POL-04 but no agent can become active; allowing breaks POL-04.
  - T14 revokes credentials (P1-05) and retires agent-specific policies (P1-06): neither plan names an interface for it.
  - `lifecycle_transitions.actor_type` has no `service_account`, although service accounts may hold the roles that take the other transitions; a migration widens it in pull request 4.
  - Separation of duties looks at current assignments: a former delegate who holds the advisory role could decide on a proposal they helped write, and an advisory member or operator with the owner role could reassign an agent to themselves.
  - Which lifecycle notifications become inbox items (T4, T7, T8 and T11 notify people): pull requests 5 and 7, with the migration that widens `inbox_items.kind`.

### 2026-10-19: use cases and agents (PR 2)

- `internal/inventory`, the domain package of the plan, with its queries in `internal/inventory/queries` (sqlc package `inventorydb`, which `task verify:gen` now checks). It takes the caller of each operation and checks its permission itself, through the Authorizer, with the agent's relationship in the context, so that a token's scopes and break-glass apply. A `Refusal` says why a request is refused; the REST API maps its kinds to `bad_request`, `not_found`, `forbidden`, `conflict` and `precondition_failed`, with a detail that names nothing internal.
- **Proposals, transition T1** (`proposeAgent`). Only a person with the owner role proposes, and becomes the primary owner (INV-02). The proposal carries the metadata of INV-01: a vendor or a framework, a deployment location, environments, a risk tier, and data categories from the setting `inventory.data_categories`. Its use case must exist and not be rejected, and its slug must be free (`conflict`). One transaction writes the agent, its primary owner, its governance state at a new version, the row of T1 in `lifecycle_transitions`, and `whitetower.agent.created.v1`.
- **The governance state.** P1-07's interface is `inventory.StateVersions`, whose `Next` gives the version of a change, called as late in its transaction as it can be; `SequenceVersions` takes the next number of `governance_state_version_seq` until P1-07 adds its lock and its notification. The record of each agent holds its lifecycle state, its halt mode, the lease of its risk tier (setting `killswitch.lease_ttl_seconds`), and what policies see of it: slug, kind, risk tier, data categories, labels and the owner's ID.
- **Edits** (`editAgent`) need If-Match. The agent's owners and delegates edit it, and operators any agent. The slug and the kind never change, the use case only while the agent is a draft, and never to a rejected one; a retired or rejected agent no longer changes; an edit keeps a vendor or a framework. An edit of the risk tier, the data categories, the labels or the halt mode publishes the governance state at a new version. An edit that changes nothing takes no new version.
- **Use cases.** Only a person with the owner role creates one. Only its creator edits it, while it is a draft or changes were requested, and no agent it justifies waits for a decision. `listUseCaseDecisions` reads the decisions that pull request 4 records.
- **Reads.** The user role sees only active agents and the use cases of active agents; the others answer `not_found`. Agents are listed by slug, use cases and decisions newest first. An agent shows its run state, from its own halts and the fleet's, and coverage C0 until step 8 computes it (pull request 6): nothing records credentials, instances or drills before P1-05, P1-07 and P1-08. `listDataCategories` serves the setting.
- **Filters and text search** of `listAgents` and `listUseCases` answer `not_implemented` until pull request 6 builds them, rather than being ignored.
- **`IsOwner`** tells whether a principal is an agent's primary owner or one of its delegates; P1-16 checks ownership with it.
- Three event types of the core: `whitetower.agent.updated.v1`, with the agent as subject, and `whitetower.use_case.created.v1` and `whitetower.use_case.updated.v1`, without one, since a use case can justify several agents. An update names every member that changed, and copies the values of all but the texts that people write (an agent's description and harness, a use case's texts), as `comment_given` does for the comments of transitions.
- Tests: proposals and their governance state, transition and event; the metadata of INV-01, one case per rule; use cases that do not exist or were rejected; taken slugs; who may propose, edit and create use cases, break-glass, scoped tokens and service accounts included; what the user role sees; pages; edits at a stale version, without changes, of what policies see; owners and delegates; a fleet halt; and the same operations through the API, with each refusal's problem.
- Follow-ups:
  - P1-08 folds the active selector halts into a new agent's governance state, where `Propose` says so.
  - The agents of the evaluation seed have no governance state until their first edit, which writes it.

### 2026-10-19: ownership (PR 3)

- **Owners** (`listAgentOwners`): the agent's assignments, the current ones first, then those that ended, each the latest assigned first, with who made and who ended each one, and why. Whoever sees the agent sees its owners.
- **Reassignments** (`reassignAgentOwner`) by the advisory committee and operators (`agent.ownership.reassign`), for a reason, with If-Match. The former primary owner's assignment ends with that reason, the new owner's assignment as a delegate ends if they had one (`became the primary owner`), and a pending transfer is cancelled. The agent takes a new governance state version, since policies see the owner.
- **Delegates** (`addAgentDelegate`, `removeAgentDelegate`): the agent's owners, delegates included, and operators manage them; a removal needs a reason.
- **Transfers.** Only the primary owner offers one, to someone else (`requestOwnershipTransfer`). It waits in its recipient's inbox, as an item of kind `ownership_transfer` that pull request 7 lists, and the agent shows it (`pendingOwnershipTransfer`). An agent has one pending transfer at most (`conflict`). Its requester or an operator cancels it, and its recipient accepts or declines it; once closed, it answers `conflict`, and it leaves the inbox. Accepting needs the owner role: the former owner's assignment ends (`ownership transferred`), and the agent takes a new governance state version. A transfer whose giver no longer owns the agent is refused (`conflict`), should a later change of the primary owner forget to cancel it.
- **Who may own.** A new owner, a delegate and the recipient of a transfer must be an active person who holds the owner role, from IdP groups through the role mapping or from local role bindings, as authentication resolves them (`inventory.Options.RoleMapping`); anyone else is `bad_request`. The owners of a retired or rejected agent no longer change.
- **One change at a time.** Transactions run at read committed, so two reassignments at the same version both passed their checks, and the second failed on the unique index of primary owners: an internal error instead of `precondition_failed`. Every change of an agent's owners or transfers now locks the agent's row first. `TestReassignmentsUnderWayTogetherHappenOneAfterTheOther` holds the row of the governance state until both reassignments wait, and fails without the lock.
- **Exactly one primary owner.** The database enforces at most one (`agent_owners_one_primary`), and the inventory at least one, by ending the former owner's assignment and adding the new one in the same transaction, as the data model's table of invariants says. Step 3 said that the database enforces both: it would take a deferred constraint trigger, which the data model did not choose.
- **The agent's ETag** changes with its owners and its transfers, so that an edit made on what the caller read before is refused.
- One event type of the core: `whitetower.agent.ownership_changed.v1`, with the agent as subject and the change as the action of its facts: `owner_reassigned`, `delegate_added`, `delegate_removed`, `transfer_requested`, `transfer_cancelled`, `transfer_accepted` or `transfer_declined`. A change of the primary owner carries the former owner and the governance state version; the reasons that people write stay in the inventory.
- Tests: reassignments by the advisory committee and operators, refused to owners, at a stale version, to the same owner and without a reason; targets that are users, inactive, service accounts or no principal at all; delegates added twice, removed without a reason or when they are not one, and acting for the owner; every path of a transfer: declined, cancelled by its requester and by an operator, refused to an inactive recipient, accepted by its recipient, offered by anyone but the primary owner or to oneself, accepted after a reassignment or after its giver lost the agent; delegates who become the primary owner; the history's order and pages; retired agents; concurrent reassignments; and the same operations through the API, with each refusal's problem.
- Follow-ups:
  - A pending transfer has no deadline: `ownership_transfers.status` allows `expired`, which nothing sets. A transfer whose recipient becomes inactive, or loses the owner role, waits until its requester or an operator cancels it. The lifecycle guard job (pull request 5) could expire both.
  - Retiring or rejecting an agent (pull request 4) should cancel its pending transfer, which can no longer be accepted.
  - Reassigning an agent to oneself is allowed, so that an operator or an advisory member who also holds the owner role can take over an agent whose owner left. The separation of duties of pull request 4 should therefore look at who owned the agent when it was submitted, not only at its current owners (open question of pull request 1).

### 2026-10-20: the accepted design of the halt path

The maintainer accepted the design note of the halt path on 2026-10-20 ([P1-08's progress notes](P1-08-kill-switch.md#progress-notes)). It binds every plan that changes what enforcement points see, this one included, and its section 14 says what changes here.

- **The first pull request of P1-07.1 lands before pull request 4,** so that the lifecycle engine and the guard job are built and tested against the version counter (section 2) rather than a stub. It brings the writers of pull requests 2 and 3 under the lock rules of section 2: `LockAgent` takes `FOR NO KEY UPDATE` instead of `FOR UPDATE`, and `publishState` locks the agent's state row before `Next`. It removes `SequenceVersions` and the query `NextStateVersion`, and the evaluation seed writes each seeded agent's state row, as T1 does. That settles the follow-up of pull request 2 on the seed.
- **Pull requests 4 to 8** add:
  - the lifecycle engine's entry point for the transitions White Tower makes itself (T7, T8, T11, T12; section 8). It runs in its caller's transaction and at its version, checks no permission and no If-Match, never refuses, and gives the agent's row a new version. T12 skips drills, which do not suspend the agent (section 13, decision 1);
  - the active selector halts that an agent matches, added after its version in every write of the state record, in `publishState`, through an interface of P1-08: the fold that `Propose` marks becomes a fold in every write;
  - the shared form of the selector halts' advisory lock, with the key that `internal/govstate` defines, taken first in every writer that creates an agent or changes its labels or risk tier (T1, `editAgent` and the bulk import), since at read committed such a writer and a selector halt would otherwise miss each other (section 8);
  - a guard job that suspends one agent per transaction (step 7);
  - a bulk import that writes at most 100 agents per transaction (step 11);
  - coverage C3 through an interface that P1-08 implements (step 8); until then, no agent reaches C3;
  - `state_version` in `whitetower.agent.updated.v1`, required when a change concerns what enforcement points see.

### 2026-10-21: settings registered by P1-17

On 2026-10-21 the maintainer decided that the settings get a plan of their own, [P1-17](P1-17-settings.md), with which each plan registers the keys it owns. P1-17 registers, on this plan's behalf and in `internal/inventory`, the five keys that the first migration seeds for it, and the key that pull request 6a seeds (migration `00014`), with these rules (P1-17, step 6):

| Key | Rules | A change notifies the steering committee |
| --- | --- | --- |
| `inventory.data_categories` | At least one category, distinct and not blank, each of at most 63 characters. A category stays while an agent that is neither retired nor rejected, or a use case that is neither validated nor rejected, names it, since the inventory refuses any edit of their categories that keeps one the setting lacks | No |
| `lifecycle.review_interval_days` | The four risk tiers, none missing and no other, each 1 to 730 days | Yes |
| `lifecycle.review_grace_days` | 0 to 90 days | Yes |
| `lifecycle.review_reminder_days` | 1 to 10 distinct numbers of days before the due date, each 1 to 365 | No |
| `lifecycle.review_signoff_risk_tiers` | Distinct risk tiers, which include `high` and `critical` (step 6) | No |
| `inventory.coverage_period_days` | 1 to 365 days (the maintainer's decision of 2026-11-30, pull request 6a) | Yes: a longer period overstates coverage |

- No plan gave the bounds of the intervals, the grace period and the reminders, or said which of these keys notify the steering committee: the maintainer accepted those above on 2026-10-22.
- So that the rule of `inventory.data_categories` holds at read committed, P1-17 pull request 1 makes the inventory read the setting `FOR SHARE` where it checks categories (`checkCategories`): a removal and a proposal or an edit that names the category then wait for each other rather than miss each other (P1-17, step 6).
- None of these keys needs an effect after commit: a review stores its due date, the end of its grace period and whether it needs a sign-off when it is scheduled, so a change of the interval, the grace period or the sign-off tiers applies to the reviews scheduled after it; the reminders and the categories are read at use.
- Nothing reads the four `lifecycle.review_*` keys before pull request 5, which reads them at use and may tighten these rules in their registration.
- `lifecycle.review_unused_tooling_days` is P1-16's: its pull request 2 adds it, and registers it with P1-17, or P1-17 registers it if P1-17 lands second (P1-16, step 3).
- P1-17's notifications to the steering committee, like DC-4's notices of grants (P1-03, step 4), ask for no action, so no handling takes them out of the inbox. Pull request 7 adds a way for such an item to leave it: each member of the role the item is addressed to has their own copy, and dismissing it takes it out of that member's inbox only, with the record of who dismissed what (the maintainer's decision of 2026-10-22; P1-17, step 4).

### 2026-10-29: label keys follow the decision request schema (fix)

A fix outside the eight pull requests, from point 31 of RFC-0001's review ([P0-03's progress notes](../phase-0/P0-03-module-contracts.md#progress-notes) of 2026-10-22, corrections, part 3).

- **Label keys.** The inventory accepted the keys that match `^[a-z0-9._/-]{1,63}$`, so a key could start or end with `.`, `_`, `-` or `/`. The decision request's schema refuses such a key: an enforcement point that validates the subject it builds from the agent's state would deny every call of that agent with `error.invalid_request`. CORE-17 (module contracts, section 5.9) says that this subject always matches the schema. The inventory (`labelKeyPattern`) and the `Labels` schema of the OpenAPI document now take the schema's pattern, `^[a-z0-9]([a-z0-9._/-]{0,61}[a-z0-9])?$`: 1 to 63 lowercase letters, digits and inner `.`, `_`, `-` and `/`. The refusal and the document's description say so, and `task gen` changed only the comments of the generated code.
- **No migration.** There is no release yet, so no stored agent needs its keys changed.
- **The other subject properties,** compared with the schema as CORE-17 asks:

  | Property | Request schema | Inventory | Result |
  | --- | --- | --- | --- |
  | `slug` | `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$` | The same pattern, in the inventory, the OpenAPI document and the database's check; a slug never changes | Agrees |
  | `kind`, `risk_tier` | `in_house` or `third_party`; `low`, `medium`, `high` or `critical` | The same values, in the inventory and the database's checks | Agrees |
  | `owner` | A UUID in lowercase | The primary owner's principal ID, which the state encodes in lowercase; every agent has exactly one primary owner | Agrees |
  | `labels` | At most 64, with values of at most 255 characters | The same bounds, counted in characters | Agrees |
  | `data_categories` | At most 32, distinct, each of 1 to 63 characters | 1 to 32, distinct, each of at most 63 characters and held by the setting `inventory.data_categories` | An empty category passed the inventory's own checks, and only the setting, which holds none, refused it. `dataCategories` now refuses one whatever the setting holds |

  `environment` comes from the enforcement point's registration, not from the inventory.
- **The OpenAPI document keeps its data categories as they were.** `minLength: 1` on the items of `dataCategories` is a breaking change for oasdiff 1.32.1 (`request-property-min-length-set`, an error) in `proposeAgent`, `editAgent`, `createUseCase` and `editUseCase`, which fails CI. An empty category was already refused as `bad_request`, so the API answers as before; only the refusal's detail changes. The new pattern of `Labels` gives warnings only (`request-property-pattern-changed` and `response-property-pattern-changed`).
- Use cases share the check of data categories, so they refuse an empty category too.
- Tests: label keys through the inventory and through the API, one case per rule: keys that the schema allows, up to 63 characters, then a leading or trailing `.`, `_`, `/` or `-`, 64 characters, an uppercase letter and an empty key; the inventory's pattern, the OpenAPI document's and the schema's are the same (`TestTheInventoryTheAPIAndTheDecisionRequestShareTheLabelKeyPattern`); and an empty data category is refused, even from a setting that holds one.

### 2026-11-12: lifecycle engine, the proposal phase (PR 4a)

**Pull request 4 in three parts.** The agent of pull request 4 stopped before writing code: the whole of it came to about 2,200 changed lines, generated code aside. The maintainer chose three parts, each from `main` once the part before it is merged (rows 4a, 4b and 4c of the table above). Its two conditions hold: the first pull request of P1-07.1 is merged, and the lifecycle and the requirements say that drills do not suspend.

**Decisions of 2026-11-12.** The maintainer decided the split and the service accounts; the review answered the other questions:

| Question | Decided by | Decision |
| --- | --- | --- |
| What P1-06's stub answers for `agent_policy_active` (open question of pull request 1) | The review | No agent policy is active until P1-06 lands, so POL-04 holds. No agent reaches `ready` before P1-06, since T7 needs an active agent policy, and the evaluation seed's `doc-indexer`, suspended from `active`, cannot be reinstated: T13 checks the invariants of the state it returns to. Part 4b builds the stub |
| Separation of duties (open questions of pull requests 1 and 3) | The review | `not_owner_or_creator` refuses the creator of the agent or of its use case, and whoever is or ever was the agent's primary owner or one of its delegates, whether the assignment ended or not. The lifecycle's section 4 says so |
| Service accounts | The maintainer | A service account takes only T10, suspend, when its roles allow it, and never T9, T13 or T14: retirement cannot be undone, so a stolen automation token must never retire agents. As before, the decisions on a proposal (T4 to T6) are people's. The principal's kind decides, so that a person's own service account is refused too, with `forbidden`. Part 4a refuses service accounts every action but suspend, and part 4b writes the rule beside "People decide on proposals" in the lifecycle |
| T14's revocation of credentials and retirement of agent-specific policies | The review | P1-05 and P1-06 add their hooks into T14 when they land |
| The review of T9, and the open review that T14 cancels | The review | Pull request 5, which builds reviews |
| The advisory committee's inbox item of a submitted proposal | The review | Part 4a adds it at T2 and takes it out at T3 to T6; part 4b, at T14 |
| The engine's table | The review | A Go table, with a test that parses `agent-lifecycle.yaml` and fails when the two differ |
| Property tests | The review | 10,000 sequences on the decision core, and about 200 on PostgreSQL, in part 4b |

**What part 4a builds:**

- **`transitionAgent` for T2 to T6** (`Inventory.Transition`): submit, withdraw, request changes, reject and validate. One transaction locks the agent's row (`FOR NO KEY UPDATE`), then its use case's, checks, moves the agent at the version the caller read, applies the effects, and writes the governance state, the transition's row and `whitetower.agent.lifecycle_changed.v1` at one governance state version. activate, suspend, reinstate and retire answer `not_implemented` until part 4b.
- **Refusals, in this order:**
  - an action that is not one, or that White Tower takes itself: `bad_request`;
  - an agent that the caller may not see: `not_found`, as for reads;
  - a service account, a missing permission, or an owner of another agent submitting or withdrawing: `forbidden`. The action's permission goes through `Authorize` with the agent's relationship, so an API token needs it among its scopes (ST-19);
  - separation of duties: `forbidden`;
  - a stale If-Match: `precondition_failed`;
  - a state the transition does not start from: `conflict`;
  - a missing comment: `bad_request`;
  - the other guards: `conflict`, with a detail that names each guard that does not hold.
- **The engine's table** holds the fourteen transitions of `agent-lifecycle.yaml`, with their states, actors and guards, and each guard of a built transition is checked by name. A test parses the file and fails when the two differ. The effects are in the code of each transition.
- **The use case follows the decisions** while no decision has made it final: T2 submits it, T3 takes it back to a draft once no agent that it justifies is proposed, and T4 to T6 decide on it. Each decision records its comment in `use_case_decisions`, with the agent. A new status gives the use case a new version, so an edit read before it fails.
- **Decisions on agents that share a use case happen one after the other.** The use case's row is locked before the guards read it; otherwise an agent could be validated on a use case that a concurrent decision rejected (`TestDecisionsOnOneUseCaseHappenOneAfterTheOther`, which fails without the lock).
- **The inbox.** T2 adds an item of kind `use_case_validation`, addressed to the advisory role, about the agent, and T3 to T6 take it out. `ResolveInboxItems` now matches the kind too, so that closing one kind of item about a subject leaves the others open.
- **A rejection cancels the agent's pending ownership transfer**, which could never be accepted (follow-up of pull request 3); part 4b does the same at T14.
- **`listAgentTransitions`** (`Inventory.Transitions`): the history, newest first, with each actor's display name, the reason, the comment and the version. Whoever sees the agent sees its history.
- **Migration `00010`**: `lifecycle_transitions.actor_type` takes `service_account`, with a schema check (open question of pull request 1).
- **The description of `transitionAgent`** names former owners and delegates among those that separation of duties refuses; the generated code changed in its comments only.

**Tests:** each transition with its history, version, event, use case and inbox item; each decision with its record; a withdrawal while another agent of the use case waits; decided use cases shared by several agents; separation of duties for a delegate, a former delegate, the primary owner, the agent's creator and the use case's creator (ST-18); each refused caller, service accounts and break-glass included; a token with and without the action's scope (ST-19); stale versions, wrong states, unknown and unbuilt actions; a rejection that cancels a transfer; the history's pages; concurrent decisions on one use case; the table against the file; 10,000 random sequences of T2 to T6 on the decision core; and the same through the API, each guard of T2 and T6 refused with `conflict` and its name, and validating one's own use case refused (ST-23).

**Differences from the plan:**

- Step 5's 10,000 sequences cover T2 to T6 in this part. Part 4b runs them over every transition that people take, and about 200 on PostgreSQL.
- The notes for implementers ask to generate the guards from the table. The engine reads its own Go table, which a test keeps equal to the file's, so no generator is needed.

**Follow-ups:**

- Parts 4b and 4c, as their rows say. For 4c, this reading of the [design note](P1-08-kill-switch.md#progress-notes), section 8, was accepted on 2026-11-12:
  - the entry point locks the agent's row, then its state row, both before it calls `Next`; a caller that has already called `Next`, such as a halt, holds both already, so the entry point never waits under the head (a test covers that path);
  - it never fails its caller's transaction because a guard does not hold: T7 and T8 leave the agent as it is, and T12 leaves an agent in any state but `validated`, `ready` or `active` as it is;
  - it gives the agent's row a new version, so an edit whose If-Match was read before it fails;
  - it writes only the lifecycle state of the state row, skipping the selector halts' fold, and reads no setting.
- P1-05 and P1-06 add their hooks into T14: the revocation of the agent's credentials and the retirement of its agent-specific policies.
- Pull request 5 schedules the first review at T9, and cancels the open review at T14.
- The notifications to the owner of T4 to T6 (`notify_owner`) wait for pull request 7, with the inbox.

### 2026-11-16: lifecycle engine, into and out of service (PR 4b)

**What part 4b builds:**

- **`transitionAgent` for T9, T10, T13 and T14:** activate, suspend, reinstate and retire, with the permissions `agent.activate`, `agent.suspend`, `agent.reinstate` and `agent.retire`. Every action that people take is now built, so the engine's `not_implemented` refusal is gone.
- **The guards of these transitions** (lifecycle, section 4):

  | Guard | How the engine reads it |
  | --- | --- |
  | `use_case_validated` | The status of the agent's use case |
  | `agent_policy_active` | P1-06's interface, `inventory.AgentPolicies`, asked in the transaction. `cmd/whitetower/main.go` wires `inventory.NoAgentPolicies`, which answers that no agent has one, so POL-04 holds: no agent becomes active, and none is reinstated to `ready` or `active` |
  | `harness_declared` | The agent's harness. A ready agent always has one, since the database refuses one without it (`agents_ready_needs_harness`) |
  | `not_halted` | The effective run state: the agent's own halts and selector halts in its governance state, and the fleet's |
  | `review_not_overdue` | No open review of the agent, scheduled or awaiting a sign-off, whose grace period ended before the application's clock. It holds while no review exists, until pull request 5 schedules them |
  | `previous_state_invariants_hold` | What the remembered state needs: `validated` a validated use case, and `ready` and `active` also an active agent-specific policy and a declared harness. T13 checks the owner and the run state with guards of their own |

- **Suspension and reinstatement.** T10 records the state it comes from, the reason `manual` and its time from the clock; the transition's row and its event carry the reason. T13 returns the agent to that state and clears the suspension. T9 records `activated_at`, and T14 `retired_at`; a suspended agent that retires keeps no suspension, as the database requires.
- **Service accounts take only T10**, judged by the principal's kind, so a person's own service account is refused T9, T13 and T14 with `forbidden` too. The lifecycle says so beside "People decide on proposals".
- **T14** cancels the agent's pending ownership transfer and takes a retired proposal out of the advisory committee's inbox. The lifecycle does not say what it does to the submitted use case of a proposed agent, so it does what T3 does: the use case goes back to a draft once no agent that it justifies waits for a decision.
- **The order of a transition.** It locks the agent's row, then its governance state, both before its checks, as section 2 of the [design note](P1-08-kill-switch.md#progress-notes) orders them, then the use case's row, then takes its version. The run state that `not_halted` reads therefore holds until it commits: an agent or selector halt, which locks the state of the agents it covers, either committed before and shows, or waits. A fleet halt locks only `fleet_state`, which the transition reads without a lock: a fleet halt that commits during an activation does not refuse it, and the fleet's run state stops the agent anyway. Locking `fleet_state` would make fleet halts wait for transitions (NFR-03).
- **`getAgentActions`** (`Inventory.Actions`): the actions that people take which the agent's state allows, in the order of the lifecycle, each with its transition, whether it needs a comment, and what refuses it to the caller: `permission`, when their kind, roles, grant's scope, token's scopes or break-glass session do not allow it, then each guard that does not hold, but the comment. It reads in one transaction, without locks; whoever may not see the agent gets `not_found`.

**Tests:** activation by the owner and by an operator, with its version, event and history; each guard of T9 refused with `conflict` and its name, a halted fleet included; suspension from `validated`, `ready` and `active` by a service account, and reinstatement back there; each guard of T13, a review whose grace period has not ended, the owner refused; a retired proposal, out of the inbox, with its use case withdrawn and its transfer cancelled, and a retired suspended agent; every refused caller, service accounts of the operator and advisory roles, another owner, the advisory committee activating, a break-glass session, a token without the action's scope (ST-19) and a user; the actions and their refusals for an owner, the advisory committee and a service account; an activation that waits for a halt under way, which sees it; and the same through the API, each guard of T13 refused with `conflict` and its name, and `activate` refused with `agent_policy_active` and every other guard that does not hold, under the stub that `main.go` wires (ST-23).

**Property tests:**

- **On the decision core,** 10,000 random sequences of 24 steps over the nine actions that people take, by callers of every role and kind. The facts follow a model from step to step: the owner leaves and comes back, policies and halts come and go, a harness is declared, a review lapses, a decision on another agent makes the use case final, and White Tower takes T7 and T8 as part 4c will. Each move is checked against the lifecycle's rules, and the test fails unless every state and every transition that people take is reached.
- **On PostgreSQL,** 200 random sequences of 10 steps through `Inventory.Transition`, with a model of the lifecycle written apart from the engine. After each step, the refusal is the one the model expects, and the database agrees with the model: the agent's state, the state it remembers and its reason, its use case, its activation and retirement, its governance state, its history, its audit events and the advisory committee's inbox. It runs in about 40 seconds on Docker Desktop.

**Differences from the plan:** none. The tests move agents to `ready` with SQL, as T7 will, until part 4c builds it.

**Follow-ups:**

- Part 4c, as its row says.
- P1-06 implements `inventory.AgentPolicies` and wires it in place of `NoAgentPolicies`. A transition asks it under the agent's row lock, which the entry point of part 4c also takes when a policy is activated or retired.
- Pull request 5 schedules the first review at T9 and cancels the open review at T14; P1-05 and P1-06 add their hooks into T14.

**The review of 2026-11-16.** The review accepted the part as one pull request, and answered its open question: the lifecycle's section 6 says that owners cannot reinstate their own agents, which the table did not enforce, since the owner role lacks `agent.reinstate` but an operator or an advisory member may also own an agent.

- T13 gains the guard `not_owner_or_creator`, as T4 to T6 have it. An operator or an advisory member who is or ever was the agent's primary owner or one of its delegates, or who created the agent or its use case, is refused reinstatement with `forbidden`; another operator or advisory member reinstates it. Putting an agent back into service is the decision of someone independent.
- `agent-lifecycle.yaml`, the lifecycle's T13 row and the description of `transitionAgent` say so.
- Tests: an operator who is a delegate, an advisory member who was once the primary owner and the creator of the agent's use case are refused, `getAgentActions` names the guard for each of them, and another operator reinstates the agent (ST-18). Both property tests have callers whom separation of duties refuses, and the decision core's fails unless some sequence asks one of them to reinstate the agent.

### 2026-11-17: lifecycle engine, the transitions White Tower makes (PR 4c)

**What part 4c builds:**

- **The entry point for the transitions White Tower makes,** `Inventory.SystemTransition(ctx, tx, agentID, cause)`, for T7, T8, T11 and T12. Its callers are an edit that declares a harness (T7), the guard job of pull request 5 (T11), P1-06's activation and retirement of agent-specific policies (T7 and T8) and P1-08's agent halt (T12). It follows the reading of the [design note](P1-08-kill-switch.md#progress-notes), section 8, accepted on 2026-11-12:
  - it runs in its caller's transaction and at its version, through `StateVersions.Next`, and checks no permission and no If-Match;
  - it locks the agent's row, then its governance state, both `FOR NO KEY UPDATE`, before it calls `Next`. A caller that has already called `Next`, as a halt does, holds both already, and locking them again waits for nothing;
  - it reports whether the agent moved, and never fails its caller's transaction because a guard does not hold or the agent is in a state that the transition does not start from: the agent then stays as it is. A cause that names no such transition, or no reason of T11, is a fault of its caller, which fails;
  - it gives the agent's row a new version, so an edit whose If-Match was read before it fails with `precondition_failed`;
  - it changes only the lifecycle state of the governance state (`SetStateLifecycle`), keeping the lease, the halt mode, the attributes and the halts, skips the selector halts' fold, and reads no setting;
  - it writes the `lifecycle_transitions` row and `whitetower.agent.lifecycle_changed.v1` with the system as actor. `apply` and the entry point share the code that writes them (`record`).
- **The guards of these transitions** are in the engine's table with the others, and the entry point reads only what its transition's guards need, so that a halt reads no policy, no owner and no review:

  | Transition | Guard | How the entry point reads it |
  | --- | --- | --- |
  | T7 | `agent_policy_active`, `harness_declared` | P1-06's `AgentPolicies`, asked under the agent's row lock, and the agent's harness |
  | T8 | `agent_policy_or_harness_missing` | The same, negated |
  | T11 | `owner_inactive_or_review_overdue` | The reason that its caller asserts must hold: `owner_inactive` while the primary owner is inactive, `review_overdue` while an open review's grace period has ended before the application's clock. The suspension records that reason, never one that does not hold |
  | T12 | `agent_halt_issued` | The halt that its caller names is an agent halt of this agent, other than a drill, at the transaction's version: a drill suspends nothing (section 13, decision 1). The caller holds the version already, so `Next` returns it without moving the head |

- **T7 when an edit declares a harness.** An edit that declares or replaces the harness of a validated agent asks for T7, in its transaction, after its own change and its event. With P1-06's stub, T7 never fires. A harness can be replaced but not removed (pull request 1), so no edit takes T8: only P1-06's retirement of a policy does.
- **T7 after T6 and T13** (the review of 2026-11-17). An agent that T6 validates, or that T13 reinstates to `validated`, may already have an active agent-specific policy and a declared harness; the lifecycle makes it ready whenever T7's guards hold, so the transition asks for T7 in its transaction, after its own record. Both share one governance state version: T6's or T13's by the person, then T7's by the system. Under P1-06's stub, nothing moves.
- **The selector halts' fold.** Every write of the state record, in `putState`, adds after its version the active selector halts that the agent matches, through `inventory.SelectorHalts`, which P1-08 implements; `cmd/whitetower/main.go` wires `inventory.NoSelectorHalts`, which answers that none is active. The halts a state carries stay: only a release removes one (section 8). T1 now folds too, in place of the mark that pull request 2 left.
- **The shared form of the selector halts' advisory lock,** with the key `govstate.SelectorHaltsLock`, is the first statement of T1 (`Propose`) and of an edit whose request names the labels or the risk tier, so that a writer never waits for it while it holds a row.
- **`state_version` in `whitetower.agent.updated.v1`.** The four members that enforcement points see through an edit are `risk_tier`, which also sets the lease, `data_categories`, `labels` and `halt_mode`; the slug and the kind never change, and the owner changes in `agent.ownership_changed`. The schema requires `state_version` when `changed` holds one of them, and forbids it otherwise (the review's decision of 2026-11-17): an event that carries a version then states that the edit changed what enforcement points see at that version, and the audit writer refuses one that would point at a version that no change of the edit holds. The design note asked for "required"; the review added "and only then". The inventory already wrote it exactly then, and the example stays valid. When an edit's harness makes the agent ready, T7's own event carries the version, and the edit's does not.

**Tests:** an edit that declares a harness, without and with an active agent policy, its version, history and events; T6 and T13 to `validated`, without a policy, which leave the agent validated, and with a policy and a harness, which leave it ready with both transitions at one version; each transition White Tower takes, moving the agent or leaving it as it is: T7 with and without a policy and of a suspended agent, T8 with and without a policy, T11 for each reason, when it holds and when it does not, and of a suspended agent, and T12 for a halt of another agent; causes that are not one; a halt that suspends a validated, ready and active agent at its own version, keeping the lease, the attributes and the halt, and refuses an edit read before it; a drill and a halt of a draft, which suspend nothing; a halt that holds the head and waits for nothing, while another session holds the selector halts' lock, the fleet's row, the owner's row and the tables of settings, reviews, use cases and owners, and a writer waits for the agent's row; the entry point locking the agent's state before the head; reinstatement after T11; the fold at T1, its absence at T7, and halts that stay after the labels change; a proposal and the edits of the labels and of the risk tier waiting for a selector halt under way while they hold no lock of the agent, and an edit of the name that does not wait; and three cases of `whitetower.agent.updated.v1`. Both property tests now take T7 and T8 through the entry point, and their models make an agent that T6 or T13 leaves validated ready when T7's guards hold: the PostgreSQL one checks after each step that the entry point moved the agent exactly when the model expects, and counts its rows and events. The tests that brought agents to `ready` with SQL use it too; their validated agents have a harness but no policy, or they would be ready. `TestEveryGuardOfABuiltTransitionIsChecked` covers every transition but T1.

**Differences from the plan:**

- The row says "T7 when an edit declares a harness"; an edit that replaces one asks for T7 as well, since the guard decides and the call costs only the agent's state lock.
- T11 records only the reason that its caller asserts, and only while it holds, rather than the guard's "owner inactive or review overdue" on its own, so that the history never names a reason that did not hold.

**Follow-ups:**

- Pull request 5: the guard job calls `SystemTransition` with `auto_suspend` and the reason it found, one agent per transaction; the notifications of T7, T8 and T11 wait for pull request 7, with the inbox.
- P1-06 implements `AgentPolicies` and calls `SystemTransition` with `mark_ready` when an agent-specific policy becomes active, and `unmark_ready` when one is retired, in that transaction.
- P1-06's `AgentPolicies.Active` is a plain read, which waits for no row lock (the review of 2026-11-17). On the edit path, and after T6 and T13, the entry point asks it after `Next`, while the transaction holds the head. Its tables follow the rule of the design note's section 2 on DDL under the head, as the tables of every other writer under the head do. The interface's comment says so.
- P1-08 implements `SelectorHalts` and wires it in place of `NoSelectorHalts`. Its agent halt locks the agent's row and its state, takes its version, inserts the halt, adds it to the state, gives the agent's row a new version, and then calls `SystemTransition` with `halt_suspend` and the halt's ID. Its selector halts take `govstate.SelectorHaltsLock` exclusively, first.
- The bulk import (pull request 8) takes the shared lock first in each of its transactions, as row 8 says.

### 2026-11-18: reviews (PR 5a)

**Pull request 5 in two parts** (the maintainer's decision of 2026-11-17). Before writing code, the agent of pull request 5 put the whole of it at about 2,200 changed lines without generated code. Part 5a builds the reviews (step 6). Part 5b builds the lifecycle guard job (step 7), from `main` once 5a is merged. Rows 5a and 5b of the table above replace row 5.

**Decisions of 2026-11-17.** The maintainer decided the split and the inbox items, and the review answered the rest:

| Question | Decided by | Decision |
| --- | --- | --- |
| Which review notifications become inbox items in this pull request | The maintainer | The review's own items. In 5a, `review_signoff` goes to the advisory role when a review waits for its sign-off, and leaves at the sign-off or the cancellation; every open item about a review leaves when the review is completed or cancelled. In 5b, `review_due` goes to whoever is the primary owner at each reminder, the item before it leaving, and past the due date one `review_due` goes to the advisory role. The notifications of T7, T8 and T11 stay with pull request 7, as part 4c said. Pull request 7 lists the items and adds email |
| Who signs off | The review | The lifecycle's "a member of the advisory committee other than the owner" reads as the separation of duties of T4 to T6 and T13 (`not_owner_or_creator`): nobody who is or ever was the agent's primary owner or one of its delegates, nor the creator of the agent or of its use case, signs off, and never whoever completed the review. Only a person signs off (HUM-04). The inventory checks it, and the database again |
| When the next review is due | The review | One interval after the review counts as completed: its completion, or its sign-off when it needs one (the lifecycle, section 8: "after each completed review") |
| What the audit log keeps of a review | The review | One event type, `whitetower.review.changed.v1`, with the agent as subject. Of an attestation it keeps the five statements and the keys of the tooling kept, never the comment |
| A setting outside its rules | The review | It fails the transaction, read and checked before the version is taken. No default stands in for it |
| The candidates to disable | The review | The interface reads its own period: the inventory never reads `lifecycle.review_unused_tooling_days`, which P1-16 adds |

**What part 5a builds:**

- **Scheduling.** T9 schedules the agent's first review, unless one is open, and a completed review schedules the next. A review stores its due date (the interval of the agent's risk tier, from `lifecycle.review_interval_days`), the end of its grace period (`lifecycle.review_grace_days`) and whether it needs a sign-off (`lifecycle.review_signoff_risk_tiers`), so a change of the settings applies to the reviews scheduled after it. The settings are read at use and checked against the rules of 2026-10-21, since P1-17's registry is not merged yet. T14 cancels the agent's open review.
- **Before the version.** T9 reads the settings and writes the review before it publishes the agent's state, and T14 cancels the review before it too, so that neither the settings nor the rows of reviews are read or written under the version counter (the [design note](P1-08-kill-switch.md#progress-notes), section 2).
- **Completion** (`completeReview`, `Inventory.CompleteReview`). Only a person who is the agent's primary owner or one of its delegates completes a review, with `agent.review` within their token's scopes, at the review's version, while the review is scheduled and the agent is active or suspended: the owner of an agent that White Tower suspended for an overdue review completes it, and the advisory committee then reinstates the agent. The attestation is checked as the API's schema bounds it, since the generated server does not: the five statements must all be true; `keptTooling` holds at most 500 distinct keys of 1 to 255 characters, each a candidate to disable of the review now; the comment has at most 2,000 characters. A review that needs a sign-off then waits for it in the advisory committee's inbox. Any other is completed, and the next one is scheduled.
- **Sign-off** (`signOffReview`, `Inventory.SignOffReview`), with the separation of duties above. The advisory committee's grant of `agent.review` has the scope `sign_off`; the inventory gives it the review's `signoffRequired`, not the agent's risk tier, as pull request 1 said. The owner role's grant never applies. The review is then completed, and the next one scheduled.
- **The database** refuses the same sign-offs (migration `00011`). The trigger `reviews_signoff_not_by_party` refuses, with `insufficient_privilege` as `reject_self_approval` does for policy approvals, a signer who is not a person, who is or ever was the agent's primary owner or a delegate, who created the agent or its use case, or who completed the review, and a review that nobody completed. The check `reviews_signoff_by_someone_else` stays. The migration also indexes reviews by due date, for `listReviews`. `hack/db/schema_checks.sql` checks the trigger.
- **Locks** (the review of 2026-11-18). A completion and a sign-off read the review and its agent without a lock, and refuse whoever may not see the agent, is not a person, lacks the authorization, is not an owner (a completion) or is refused by separation of duties (a sign-off), before they take any lock. Only then do they lock the agent's row, then the review's, and check again what may have changed: the owners, whoever completed the review, the version, the status and the agent's state. So they happen one after the other, and before or after the agent's automatic suspension, which locks the agent's row too, while a stream of refused requests holds no lock that an agent halt would queue behind. They take no governance state version, since enforcement points see nothing of a review, and wait for nothing outside the database: a halt waits at most for one short transaction of an allowed caller, as it does for an edit.
- **Reads** (`getReview`, `listAgentReviews`, `listReviews`). Whoever sees an agent sees its reviews: the user role, those of active agents only. A review is overdue while it is open past its due date, by the application's clock. Only a caller who may view agents' tooling sees the candidates to disable of an open review and the tooling that an attestation kept: whoever holds `catalog.view`, which P1-16's pull request 1a added, checked through the Authorizer, so that a token's scopes apply and a break-glass session never sees them. The check decides only what a review shows, and never refuses it. Lists leave the candidates out. `listAgentReviews` starts from the latest due, `listReviews` from the earliest, with filters on the status and on whether a review is overdue.
- **P1-16's interface,** `inventory.Tooling`, gives an agent's candidates to disable. `cmd/whitetower/main.go` wires `inventory.NoTooling`, which lists none.
- **One event type of the core,** `whitetower.review.changed.v1`, for a review scheduled, completed (with its status, the five statements and the tooling kept), signed off or cancelled, each with its actor.
- **The descriptions** of `completeReview` and `signOffReview` say who may complete and sign off; the generated code changed in its comments only. The lifecycle's section 8 says when the next review is due and who signs off.

**Tests:** the first review of a high risk agent, and of a medium risk one after the settings changed, with its event; each setting outside its rules, which fails the activation before it takes a version (a counter of the versions taken shows it); a completion with candidates and the tooling kept, the next review from its completion, and a delegate's that waits for its sign-off in the advisory committee's inbox; every refused completion: another owner, the advisory committee, an operator, a user, a service account, a break-glass session, a token without the scope, a stale version, each false statement, kept keys that are no candidate, repeated, empty, too long or too many, a long comment, a review no longer scheduled, and the review of a validated agent; an overdue review completed while the agent is suspended, signed off, then the agent reinstated; a sign-off, the next review from it, and a second one refused; every refused sign-off, among them a delegate, a former delegate, a former primary owner, the creator of the agent and of its use case and whoever completed the review (ST-18), and a review that needs no sign-off; the same signers refused by the database directly, an inserted review too (ST-18); a retirement that cancels a review waiting for its sign-off; refused completions and sign-offs (another owner, a service account, a user, a delegate signing off) that get their refusal at once while another session holds the agent's row, with a lock timeout of 200 ms, and an owner's completion that waits for it; what each caller reads, a token with and without `catalog.view` and a break-glass session among them, the pages and the filters; and the same through the API, with each refusal's problem.

**The property test on PostgreSQL** now models the agent's open review: T9 schedules one unless one is open, T14 cancels it, the step that makes a review overdue moves the open review's grace period into the past or gives the agent one, and the step that clears it cancels the review. After each step, the database holds as many open reviews as the model, zero or one. The helper that the tests use for reviews moves the open review that T9 scheduled rather than adding a second, which `reviews_one_open` refuses.

**Differences from the plan:**

- Step 6's reminders are sent by the guard job, so they come with step 7, in part 5b.

**Follow-ups:**

- Part 5b: the guard job, one agent per transaction, with the reminders and their `review_due` items, and its halt-path test.
- The guard job finds the owners who became inactive by its periodic sweep, every minute. A hook on P1-03's deactivation, which step 7 mentions, would suspend their agents without waiting for the sweep; it needs code in `internal/authn`, outside this plan's parts, and is left for later.
- P1-16 implements `inventory.Tooling` from `agent_tooling.last_used_at`.
- P1-17 registers the four `lifecycle.review_*` settings with the rules that the inventory checks at read.
- `Inventory.Transition` locks the agent's row before it checks the caller, as completions and sign-offs did before the review of 2026-11-18: a refused caller takes the lock that an agent halt queues behind. It is merged code outside this part, so the review queues a fix of its own. Closed by the fix of 2026-11-19, with the other writers that did the same.
- The framework mapping could name `review.changed` among the evidence of ISO/IEC 42001 A.6.2.6, beside INV-06.

### 2026-11-18: the lifecycle guard job (PR 5b)

**What part 5b builds:**

- **The lifecycle guard** (`Inventory.GuardJob`), a background job named `lifecycle-guard` that `internal/platform/jobs` runs on one replica at a time, every minute, as part 5a's notes said. `cmd/whitetower/main.go` registers it. Each run suspends first, then reminds.
- **Suspensions (INV-05).** A read without a lock (`AgentsToSuspend`) finds the agents in a state that T11 starts from, `validated`, `ready` or `active`, whose primary owner is not an active principal, or whose open review's grace period ended before the application's clock, with which of the two holds. Each agent is then suspended in a short transaction of its own, through `SystemTransition` with `auto_suspend` and the reason that the read found, the owner's first. The entry point locks the agent's row and its governance state, checks again that the agent is in such a state and that the reason holds, and records the transition and its event as the system, with the reason. When the first reason no longer holds, the same transaction tries the second. An agent whose owner came back, or that something else suspended first, stays as it is: the guard never moves an agent out of a suspension, and records only a reason that holds.
- **Reminders (INV-06; the decisions of 2026-11-17).** A read without a lock (`ReviewsToRemind`) finds the scheduled reviews whose latest reminder point has passed since their last reminder: one of the numbers of days before the due date of `lifecycle.review_reminder_days`, or the due date itself. Each review is reminded in a transaction of its own. `RecordReminder` sets `reviews.last_reminder_at`, unless the review was reminded at or after that point or is no longer scheduled, so each reminder goes out once. Before the due date, a `review_due` item goes to whoever is the agent's primary owner then, and the item before it leaves the inbox; past the due date, one `review_due` item goes to the advisory role, and the owner's last item stays. A completion or a cancellation takes them all out, as part 5a built. Each reminder records `whitetower.review.reminded.v1`, a new event type of the core, with the agent as subject, the system as its actor, and whom it went to: the owner's pseudonymous ID with the number of days, or the advisory role.
- **One agent, or one review, per transaction** ([design note](P1-08-kill-switch.md#progress-notes), sections 2 and 14). A suspension holds the locks of one agent for a few milliseconds, and the version counter only from `Next` to its commit; it reads no setting. A reminder locks only its review's row: neither the agent's row, nor its governance state, nor the version counter, since enforcement points see nothing of a review, so no halt ever waits for one. The guard takes no advisory lock, since T11 changes no label and no risk tier.
- **Settings.** The reminders read `lifecycle.review_reminder_days` at use and check it against the rules of 2026-10-21: 1 to 10 distinct numbers of 1 to 365 days. A setting outside them fails the reminders of the run, and the error names it; no default stands in for it. The suspensions read no setting and come first, so a broken setting never keeps an agent in service.
- **Failures.** An agent or a review that fails is logged through the injected logger, with its ID, and the guard goes on with the others; the run then fails, so that `job_state` and the job's metrics say so.
- **Idempotent.** A run that stops halfway leaves each agent and each review as it was, or as the guard left it, and the next run goes on from there. Two runs at once, should a replica that lost its lock still be running, suspend and remind each one once.
- **Time.** Every time that the guard compares comes from the injected clock: the end of a grace period, the reminder points and `last_reminder_at`. A day is 24 hours, as when the review was scheduled.
- **No migration.** The tables, `reviews.last_reminder_at` and the indexes that the reads use were there.

**Decisions taken in this part:**

| Question | Decision |
| --- | --- |
| How the audit log keeps a reminder | A new event type of the core, `whitetower.review.reminded.v1`, with the agent as subject, the system as its only actor, and a `reminder` that names whom it went to (the review's decision of 2026-11-18). A part may add an event type of the core, but not change a merged schema, so `whitetower.review.changed.v1` stays as part 5a merged it; and a reminder changes nothing that the review shows, since its version stays, so it is not a change of the review |
| Which reviews are reminded | Only a scheduled review, which waits for its owner. A review that waits for its sign-off is in the advisory committee's inbox already (`review_signoff`), and its owner has nothing left to do; past its grace period, it still suspends the agent |
| Several reminders that fell due while the guard did not run | Only the latest goes out: past the due date, only the advisory committee's |
| A reminder and the review's ETag | A reminder leaves the review's version as it is: it changes nothing that the review shows, so a completion read before it still applies |
| A run in which an agent or a review failed | The guard tries every one, then fails the run |

**Tests:** an owner deactivated through P1-03's `PrincipalStore.Deactivate`, as SCIM does, and a review that lapses past its grace period, each suspending its agent within one interval of the guard, which a runner of background jobs leads through PostgreSQL on a fake clock (`WaitTimers`, then `Advance`), and not before; the guard's suspensions for each state and reason, the owner's first when both hold, and the agents it leaves as they are: a review past due within its grace period, an agent suspended by hand, a draft, a proposal and a retired agent, then a second run that changes nothing; an agent that fails, logged by ID, between two that are suspended, and the run that fails; the reminders of a review at 30, 7 and 1 days, each taking the one before it out of the inbox, an owner who changed between two of them, the advisory committee's past the due date with the owner's last staying, runs that send nothing twice, a review waiting for its sign-off that is never reminded, and a completion read before the reminders that takes them all out; only the latest of several reminders that fell due; each reminder setting outside its rules, which fails the run and sends no reminder while the suspensions still happen. Two tests of the halt path, on connections that wait at most 200 ms for a lock, as part 5a's `TestARefusedCompletionOrSignOffTakesNoLock` does: while the guard holds its second agent, before it takes the version counter, the halts of the agent it suspended and of two it has not reached yet go through at once, the halt of the agent it holds times out, and the guard then leaves the halted agents as they are, suspends an agent whose owner came back only because its review lapsed, and leaves one whose owner came back in service; and while a session holds the agents' rows, their governance state and the version counter, as a halt does, every reminder goes out.

**Differences from the plan:**

- Step 7 finds the owners who became inactive "from P1-03 events and a periodic sweep". The guard sweeps every minute; the hook on P1-03's deactivation stays a follow-up, as part 5a's notes said.
- The notifications of T11 to the advisory committee and operators wait for pull request 7, with the inbox, as part 4c said.
- Step 7's end-to-end test is the test of one interval (the review's decision of 2026-11-18): it runs the guard under the runner of background jobs, on PostgreSQL, and deactivates the owner through P1-03's code, in process, with a fake clock. `test/e2e` checks a running deployment without signing in, so it cannot yet bring an agent into service or deactivate a person.

**Follow-ups:**

- Pull request 7: the notifications of T11, and the operation that lists the `review_due` items.
- A hook on P1-03's deactivation, which would suspend the agents of a person who leaves without waiting for the sweep.
- Pending ownership transfers whose recipient became inactive could expire in the guard (pull request 3's follow-up).
- P1-17 registers `lifecycle.review_reminder_days` with the rules that the guard checks at read.
- A test of the guard against a running deployment, once `test/e2e` can sign in.

### 2026-11-19: checking the caller before any lock (fix)

A fix outside the plan's pull requests, from the review of part 5a (2026-11-18). As section 2 of the [design note](P1-08-kill-switch.md#progress-notes) says, a writer makes every check that can refuse the caller before it takes any lock, the shared form of the selector halts' advisory lock included, and under the locks checks again only what can have changed. So a stream of refused requests holds nothing that an agent halt queues behind.

**Decisions of 2026-11-19.** The review of the fix decided the two points that the fix raised, both to deny more:

| Question | Decision |
| --- | --- |
| The writers of owners and transfers, and the edit, checked no visibility: a user, who sees only active agents, learned from `forbidden` rather than `not_found` that an agent in another state exists | Every writer refuses whoever may not see the agent with `not_found`, before any other check of the caller and before any lock, and again under the locks where it reads the agent again, since its state can change. The refusal is word for word that of a missing resource: `no agent has this ID`, or for the writers of a transfer `no ownership transfer of the agent has this ID`, as a missing agent or transfer gives. One function, `visible`, now decides it for the reads (`Get`, `Actions`, `GetReview`, the review that a completion or a sign-off reads) and for the writers |
| A decline checked no permission in the inventory: only the API layer refused it to a break-glass session (`declineOwnershipTransfer`) | `DeclineTransfer` refuses a break-glass session itself, before any lock, with the `forbidden` that the Authorizer gives the session for every other change: "your roles do not permit this" (ST-20). A decline still needs no other permission: whoever the transfer names declines it |

A person who keeps only the user role after they were offered a transfer of an agent that is not active can no longer decline it, since they no longer see the agent; its giver or an operator cancels it.

- **The writers that locked first.** Each now reads what decides a refusal without a lock, refuses at once, and only then takes the locks it took before, in the same order:

  | Writer | Checked before any lock | Checked under the locks |
  | --- | --- | --- |
  | `Transition` | The agent exists and the caller may see it; the caller's kind, the action's permission within their token's scopes, and ownership for the actions that only owners take (`mayTake`); separation of duties (`conflicted`, `separated`) | The same again, on the agent and the use case read under their locks, since the agent's state, its owners and its use case may have changed; then the version, the state, the comment and the other guards, as before |
  | `Reassign` | The agent exists and the caller may see it; `agent.ownership.reassign` | That the caller may see the agent; the version, the state and the new owner, as before. The permission does not depend on the agent |
  | `AddDelegate`, `RemoveDelegate` (`mayEditOwners`) | The agent exists and the caller may see it; `agent.metadata.edit`, as one of its owners or not (`mayEdit`) | The caller again, since the agent's state and its owners may have changed; the state, and the delegate, as before |
  | `RequestTransfer` | The agent exists and the caller may see it; the caller is its primary owner, with `agent.metadata.edit` (`mayOffer`) | The caller again, since the agent's state and its primary owner may have changed; the state and the recipient, as before |
  | `CancelTransfer` | The transfer exists and the caller may see its agent (`getTransfer`); `agent.metadata.edit`, as its requester or not | That the caller may see the agent; the transfer's status, as before. The requester never changes |
  | `AcceptTransfer`, `DeclineTransfer` | The transfer exists, the caller may see its agent, and the transfer names the caller (`transferFor`); for an acceptance, `agent.propose`; for a decline, that the caller is not a break-glass session | That the caller may see the agent; the transfer's status, and for an acceptance the agent's state, its primary owner and the recipient, as before. The person that a transfer names never changes |
  | The agent's edit | The agent exists and the caller may see it; `agent.metadata.edit`, as one of its owners or not (`mayEdit`) | An edit of the labels or the risk tier takes the shared form of the selector halts' advisory lock only then, and reads the agent and checks the caller again; then the version and the rest, as before. Any other edit takes no lock before its update, as before |

- **What stays as it was.** But for the two decisions, each refusal keeps its kind, its message and its precedence, since the checks made before the locks are the first ones made under them, in the same order. An allowed caller takes the same locks in the same order. `SystemTransition`, the halt path and the contracts do not change. A refused caller makes plain reads only, unless what refuses them changed between the read and the locks.
- **The other writers of the inventory** already refused before they locked: `Propose` and `CreateUseCase` check the caller before their transaction, `EditUseCase` before its update, `CompleteReview` and `SignOffReview` since part 5a. The guard job has no caller.
- **Tests:**
  - `TestARefusedTransitionTakesNoLock`, `TestARefusedChangeOfTheOwnersTakesNoLock` and `TestARefusedEditTakesNoLock`, on connections that wait at most 200 ms for a lock, as part 5a's `TestARefusedCompletionOrSignOffTakesNoLock`. While another session holds the agents' rows, and for the edit the selector halts' advisory lock in its exclusive form, every refused caller gets their refusal at once: another owner, an operator or the advisory committee without the permission, a token without the scope, a break-glass session, the recipient of a transfer in a break-glass session declining it, a service account, a delegate whom separation of duties refuses, and someone whom a transfer does not name. Each writer's allowed caller waits for the lock, and times out.
  - `TestWhoeverSeesOnlyActiveAgentsChangesNoOther`, on the same connections, while another session holds the agents' rows. On an agent that is not active, a user gets from each writer the refusal that an agent that does not exist gives, word for word: the edit, a transition, a reassignment, a new or a removed delegate, an offer, and the cancellation, acceptance and refusal of a transfer. On an active agent, they get the `forbidden` of before. The users whom `TestOwnersAndOperatorsEditAnAgent` and `TestOwnersAndOperatorsManageTheDelegates` refused on a draft now get `not_found`.
  - `TestABreakGlassSessionDeclinesNoTransfer` (ST-20): the recipient in a break-glass session declines nothing, and the transfer stays pending.

### 2026-11-30: coverage levels and instances (PR 6a)

**Pull request 6 in two parts.** Steps 8 and 9 together are too big for one reviewable part, which AGENTS.md puts at about 800 changed lines without generated code. As the review of 2026-11-26 proposed, part 6a builds the coverage levels and the instances (step 8), and part 6b the filters, the text search and the export (step 9 and ST-24), from `main` once 6a is merged. Rows 6a and 6b of the table above replace row 6.

**Decisions of 2026-11-30.** The agent of part 6a stopped before writing code on the points that its brief asked it to ask about:

| Question | Decided by | Decision |
| --- | --- | --- |
| Where the period lives: the requirements say "the configured period (default 90 days)", and no setting, configuration field or plan held it | The maintainer | A setting, `inventory.coverage_period_days`, which migration `00014` seeds with 90. Its rules are 1 to 365 days, and a change notifies the steering committee, since a longer period overstates coverage. One period serves C1, C2 and C3, and the inventory passes its start to P1-08's interface |
| Where C2 reads the decisions: only the audit log records them, stamped with the database's clock at ingestion and with the module's clock in the event | The maintainer | A table of its own, `instance_agent_decisions`: one row per instance and agent, with `last_decision_at`. P1-07 writes it when it accepts decision events, from `clock.Clock`, at most once a minute per pair, and never in the transaction of a state or a halt acknowledgement. It stands apart from `instance_agents`, whose rows state acknowledgements update and the spread of blocks reads, so that decisions never wait for those rows, nor make them wait (NFR-03, NFR-24). Nothing writes it before P1-07 |
| How the levels combine | The maintainer | An agent is at the highest level whose own facts hold, not at the top of a ladder that needs every level below it. CAT-08 and the architecture call C0 and C1 the agents without an enforcement point, and an enforcement point that serves as a gateway authenticates as its module: an agent that it governs may have no credential of its own, so under a ladder it would be at C0, where P1-16 accepts declared tooling |
| The description of `CoverageLevel`, which said that C3 means a halt or a drill "confirmed within the configured period" | The review | It follows section 7 of the [design note](P1-08-kill-switch.md#progress-notes): per agent, from its expected pairs, each acknowledged within its target. The schema does not change, and the generated code changed in its comments only |

**What part 6a builds:**

- **The levels** (INV-08), on the application's clock, within the period that starts `inventory.coverage_period_days` days of 24 hours before it:

  | Level | Its facts | Where they are recorded |
  | --- | --- | --- |
  | C1 | An active credential of the agent's own, not expired, used within the period | `machine_credentials`: `agent_id`, `status`, `expires_at` and `last_used_at`, which P1-05 writes |
  | C2 | An instance that serves the agent, connected now, of an approved module whose capabilities include `enforcement-point`, which reported decisions on the agent within the period, as that same pair | `instance_agents`, `module_instances` and `modules`, and `instance_agent_decisions`, which P1-07 writes |
  | C3 | A halt or a drill issued within the period covered the agent, which had at least one expected pair of instance and agent, each acknowledged within its target | P1-08's interface, `inventory.HaltCoverage`, from the pairs, never from a halt's status. `cmd/whitetower/main.go` wires `inventory.NoHaltCoverage`, which answers that none did, so no agent reaches C3 |

- **Where the levels show.** `getAgent` and `listAgents` show each agent's level, and so does every change that returns the agent (`proposeAgent`, `editAgent`, `transitionAgent` and `reassignAgentOwner`), read once it has committed. A change never computes a level in its transaction, so a setting outside its rules never rolls a change back, and the lifecycle guard never reads it. The lists of what belongs to an agent (its history, owners, reviews and instances) refuse whoever may not see it without computing its level.
- **Cost.** The levels of a page come from the same queries whatever its size: the setting, one query for the facts of C1 and C2 over the page's IDs, and one question to P1-08's interface with the whole page. They read without a lock, in a transaction of their own, and wait for nothing. The index of `instance_agent_decisions` by agent and the index `machine_credentials_key_id` serve them.
- **The setting** is read at use and checked against its rules, as the `lifecycle.review_*` settings are: a value outside 1 to 365 days fails the read, and no default stands in for it, so that a broken setting never makes an agent look more governed than it is.
- **One function for the other domains,** `Inventory.Coverage`, which reads an agent's level: P1-16 accepts declared tooling with it only below C2 (CAT-08). It checks no caller, as `IsOwner` does, and refuses an agent that does not exist with `not_found`.
- **`listAgentInstances`** (`Inventory.Instances`): the module instances that serve the agent (`instance_agents`), the latest connection first, then by ID, a page at a time, with the members of `Instance` only: the module's ID and slug, the instance's key, versions, host, status and times, and the bundle and state versions that it applies of the agent. Whoever may not see the agent gets, through `visible`, the `not_found` of an agent that does not exist, word for word.
- **Migration `00014`**: the seed of the setting, and the table `instance_agent_decisions`, with its primary key on the pair, its foreign keys to `module_instances` and `agents`, an index by agent, and `SELECT`, `INSERT` and `UPDATE` for the runtime role, since nothing deletes a row. The domain model shows both, and P1-07.1's step 7 says how P1-07 writes the table.

**Tests:** each level reached and lost, the highest whose facts hold, C2 without a credential and C3 with its enforcement point lost since; each fact one second inside the period and one second outside it, on the fake clock, and inside again once the setting grows; a credential revoked, expired, never used, or of a module whose ID is the agent's, and an enforcement point disconnected, lost, of a module pending or revoked, of a runtime-control module, without decisions, or whose decisions are about an agent that it does not serve, each of which leaves the agent at C0; C3 out of reach through the stub, while a test double of P1-08's interface lifts the same agent to C3; one question to that interface for a page of three agents; the level of an agent that does not exist; each setting outside its rules, which fails `Get`, `List` and `Coverage` while the guard still suspends an agent; the instances' order, ties, pages and members; the user role refused a draft's instances word for word as a missing agent's, and its owner, the advisory committee and an operator served; and the same through the API, with the members of `InstanceList` only, a bad cursor, a token without `inventory.view`, and the level that a credential gives in `getAgent` and `listAgents`.

**Differences from the plan:** step 8 asks of C1 "an active credential used recently". "Recently" reads as within the period, so that one period serves the three levels (the maintainer's decision of 2026-11-30).

**Follow-ups:**

- P1-05 writes `machine_credentials.last_used_at` from `clock.Clock`. Workload identity (AID-07) records no use, so an agent that authenticates only that way never reaches C1 through it.
- P1-07 writes `instance_agent_decisions` when it accepts decision events (P1-07.1, step 7); until then, no agent reaches C2.
- P1-08 implements `inventory.HaltCoverage` and wires it in place of `NoHaltCoverage`.
- P1-17 registers `inventory.coverage_period_days` with its rules (the note of 2026-10-21).
- Part 6b: the filters, among them coverage, which `listAgents` answers with `not_implemented` until then.

### 2026-12-01: search, filters and export (PR 6b)

**Decisions of 2026-12-01.** The agent of part 6b proposed a design before writing code, and the review and the maintainer decided:

| Question | Decided by | Decision |
| --- | --- | --- |
| How many pull requests | The maintainer | One: the filters, the text search, the filter by coverage, the filters of `listUseCases`, the export and ST-24, in commits by area. The plan keeps 12 pull requests |
| How the filter by coverage pages, when levels are computed after the query and C3 comes through `HaltCoverage` | The review | A bounded forward scan: the agents that the rest of the query selects are read by slug, 200 at a time, their levels asked together, and those at a level asked for kept. A page reads at most 1,000 agents, the scale of NFR-07, and can then be short, or empty, while `nextCursor` says that more may follow. `HaltCoverage` is asked once a batch, which the review accepted for P1-08. Refusing the filter, computing C1 and C2 in SQL, and storing a level were set aside: a stored level could show an agent more governed than its facts, and P1-08 would refresh it on the halt path |
| How the text search works | The review | `ILIKE` on the slug, the name and the description, with its wildcards and its escape escaped, without an extension or an index. Its read runs with a statement timeout of 1 s, and a search goes through a gate: one per caller and four per replica. A timeout alone would let a rogue owner's crafted searches hold the pool at 50 requests per second: what `ILIKE` costs is the length of the text times the length of the pattern, both written by people |
| What answers a search that runs out of time | The maintainer | `unavailable`, with `Retry-After` of 5 seconds, and one clause added to its meaning in the errors reference. Only SQLSTATE 57014 while the request still runs counts: a request that ends, as when its client goes away, cancels its statement with the same code, and any other failure stays internal. It is logged at warn with the operation and, through the context, the caller's ID, never with what was searched |
| How filters stay blind to hidden agents | The review | Every filter and the search run inside a `CASE` that rejects first the agents that the caller may not see, since PostgreSQL promises no order for the terms of an `AND`: neither the answer nor its cost depends on them. A principal or a use case that does not exist selects nothing, and malformed input is refused from the input alone |
| How the export bounds itself | The review | Batches of 200, each read afresh without a lock; everything that can refuse it before the response starts; a failure afterwards cuts the response off; a read deadline of two minutes and a write deadline of 30 seconds a batch; one export at a time per caller and four per replica; no cap on rows. Cells that start with a formula character after spaces are neutralized too |
| Whether an export is audited | The maintainer | Yes, with a new core event type, `whitetower.inventory.exported.v1`, which this decision lets the part add: written and committed in a transaction of its own after the checks and the gate, before the export reads any agent. The caller is its actor, and it has no subject. Its data are the format, `pseudonymize` and the filters: states, risk tiers, coverage levels, the owner and the use case in clear, and what the caller typed freely, the environment, the labels and the text, only as SHA-256 (NFR-20). It holds no count of agents, which is unknown then |
| The filters of `listUseCases`, which answered `not_implemented` and which no row owned | The review | In this part |

**What part 6b builds:**

- **Filters** (INV-09) of `listAgents`: lifecycle states, an owner or delegate, risk tiers, an environment, coverage levels, labels, a use case and a text. An agent is selected when every filter given holds. The generated server checks no constraint of the query, so the inventory checks each filter from what it holds alone, with the bounds of the schema: at most 8 states, 4 risk tiers, 4 levels and 16 labels, no value twice, environments that are slugs, labels written `key=value` with the syntax of label keys and no key twice, and texts of UTF-8 without NUL, which PostgreSQL's text and JSON refuse.
- **The text search** looks, whatever the case, in the slug, the name and the description, as the operation says; step 9 names the name and the description only. Spaces around the text do not count, and a blank text looks for nothing. `listUseCases` takes statuses and a text searched in the title and the description, by the same rules.
- **The filter by coverage** reads as the decisions say: a page stops at its size and one agent more, at the end of the agents, or after 1,000 agents read, and the next page starts after the last agent read. Each agent shows the level that the filter read.
- **The costly reads.** Every filtered read runs in a transaction whose statements run for at most 1 s (`bounded`). The gate of searches and the gate of exports each let in one read per caller, and four in all on a replica, beyond which a search or an export is refused with `rate_limited` and `Retry-After` of 1 second. The checks come before the gate, so a malformed request takes no place in it.
- **The export** (`exportAgents`, `Inventory.Export`): the agents that the filters select, with the visibility of `listAgents`, a batch of 200 at a time, each read afresh without a lock, so that an agent that leaves the caller's sight during the export is no longer exported. A response type of its own streams them, since the generated JSON response would hold every agent in memory. The checks, the gate, the audit event and the first batch come before the response starts. A failure afterwards is logged and cuts the response off with `http.ErrAbortHandler`: HTTP/1.1 closes the connection before the end of the body, and HTTP/2 resets the stream, so no client takes a cut CSV for a whole one. CSV has the operation's columns, CRLF line ends and times in RFC 3339 UTC with milliseconds; JSON is an array of the agents as `getAgent` shows them. `pseudonymize` leaves out every display name: `primaryOwnerName`, and in JSON the names of the primary owner, the delegates, the creator and the people of the pending transfer.
- **ST-24.** Every cell, and every part of one after a `;`, that starts with `=`, `+`, `-`, `@`, a tab or a carriage return, after any spaces, gets a leading quote. The operation's description says so.
- **Descriptions.** `listAgents` says that pages with the filter by coverage can be short or empty, and how searches and lists are refused; `listUseCases` refers to it; `exportAgents` says how it is refused, cut off, bounded and audited. The errors reference widens the meanings of `rate_limited` and `unavailable`. No schema changes, and no migration.
- **Writers.** The part adds no writer and takes no lock: the fix that checks the caller before any lock (2026-11-19) has nothing to apply to.

**Tests:**

- Each filter alone and together, a principal and a use case that do not exist, each malformed filter, the search in the slug, the name and the description with its wildcards and its escape as text, and the user role, which filters and searches only active agents, for agents and use cases.
- A search never reads what its caller may not see: 400 drafts with crafted descriptions make an operator's search run out of time, while a user's answers at once. With the `CASE` broken on purpose, the user's search ran out of time too.
- A read that waits past the statement timeout, behind a lock of the whole table, is refused as having run out of time, and one whose request ends is no timeout. The gate of searches, through a hook of the tests, and the gate of exports: one per caller, four in all, and one place freed once.
- The filters and the export over 2,400 agents (step 9): every page and every batch in order, for an operator and a user. The filter by coverage over the same agents, with P1-08's double asked at most five times a page, for at most 200 agents each time, all visible to the caller; a page that reads 1,000 agents and finds none; a page that stops at one agent and one more.
- An export reads each batch with the caller's visibility; a malformed export is refused and leaves the gate as it was; an export is recorded before it reads any agent, with each filter in clear or as SHA-256, and never what was typed in clear; one that cannot be recorded is refused.
- Through the API: each parameter, each problem and its `Retry-After`, the log of a timeout without what was searched, the CSV's columns, neutralized cells and line ends, JSON, `pseudonymize`, the user role, a token without `inventory.view`, the count of exports recorded, and an export cut off midway, whose client gets an error while it reads, with the server's log of why.
- ST-24 as a table, and fuzz tests of the neutralization and of the filter's checks, each run for 30 seconds.

**Differences from the plan:** step 9 says that the text search looks in the name and the description; it looks in the slug too, as the operation agreed in pull request 1 says. Step 9 suggests a trigram or a full-text search; `ILIKE` without an index serves the scale of NFR-07, and a trigram index can come later as a migration, without a change of code. The export is audited, which no plan asked: the maintainer's decision of 2026-12-01.

**Follow-ups:**

- The statement timeout bounds the filtered reads of the inventory only. No other read of the core has one, and every request shares one pool, of ten connections by default: a slow query elsewhere, such as an audit search, can still hold the pool (threat model, T-72).
- The gates are per replica, in memory: two replicas run twice as many searches and exports.
- A trigram index (`pg_trgm`, an extension) would make searches cheaper at scale, if P1-13's measurements ask for it; it needs the maintainer's agreement.
- The threat model's T-09 and ST-24 named the first four characters only; the export also neutralizes tabs, carriage returns, leading spaces and the parts after a `;`. Since the review of 2026-12-01 they say so (threat model v0.1.9), and the framework mapping names `inventory.exported` among the evidence of GDPR article 32.

### 2026-12-02: inbox and notifications (PR 7)

**Decisions of 2026-12-02.** The agent of pull request 7 proposed a design before writing code, and the maintainer and the review decided:

| Question | Decided by | Decision |
| --- | --- | --- |
| How many pull requests | The maintainer | One, in commits by area, each built and tested |
| Email and webhooks (API-05, Could) | The maintainer | Neither: each is a new path out of the deployment, which needs entries in the threat model first. Both are follow-ups |
| Who sees an item addressed to a role | The review | Whoever holds the role now, as the Authorizer reads it from their session or token: one row per item, never a copy per member written when it is created |
| Service accounts and break-glass sessions | The review | Items addressed to a role reach people only. A service account sees only the items addressed to it, and a break-glass session only those addressed to its own principal; the Authorizer refuses it the dismissal by name (ST-20) |
| What an item may reveal | The review | Nothing its reader may not see: an item about an agent hidden from them, about a subject that their roles or their token's scopes do not let them read, or that asks for a decision that separation of duties keeps from them is not listed. The Authorizer decides the permissions in Go, so that a token's scopes apply, and the one SQL query takes them as parameters. An item names its subject and its agent by ID only |
| The owner's reminder after a change of owner | The review | A reassignment or an accepted transfer gives the former owner's open `review_due` item to the new owner, before the version |
| Where an item's agent comes from | The review | A column of its own, `inbox_items.agent_id`, filled in by the migration from each item's subject, which every insert sets |
| Kinds, notices and the halt path | The review | The notices of T4 to T6 go to the primary owner, written in `apply` before `publishState`; those of T11 to the advisory committee and the operators, in `SystemTransition` after the guard check and before `Next`. The advisory committee's overdue `review_due` is work. The notices of T7 and T8 wait for P1-06, which builds the path that fires them |
| How a dismissal is recorded | The review | An append-only table, `inbox_dismissals`, and a new core event type, `whitetower.inbox.item_dismissed.v1`; a second dismissal answers 204 and records nothing |
| DC-4's notices of grants | The review | In this part, for the one way a role is granted inside White Tower: a service account created with the steering, advisory or operator role |
| T14's pending tooling requests | The review | T5 and T14 take the agent's open `tooling_request` items out of the inbox; the requests stay pending, and a job of P1-16 declines them later |
| A security test of the inbox | The review | ST-90, in the security test catalog |
| The operation, its member and its order | The review | `POST /inbox/{id}/dismissal`, answering 204; `dismissible`, an optional member of `InboxItem`; newest first, by the time of creation and the ID |

**The rule of the inbox on the halt path** (the review's decision of 2026-12-02): no inbox write runs while its transaction holds the version head. A notice that a holder of the head would cause is written before the head is taken, or by a job off the head. Every writer of this plan and of P1-16 already wrote the inbox before its version, so `inbox_items` is not a table that a writer under the head uses. A notice addressed to a person takes a key-share lock on their `principals` row, which a sign-in's `FOR UPDATE` can make wait: that happens before the head, as an `ownership_transfer` item's already did.

**What pull request 7 builds:**

- **The contracts.** The OpenAPI operation `dismissInboxItem`, the kinds of notices among the inbox's kinds, the optional member `dismissible`, and what `listInboxItems` shows and hides. `dismissInboxItem` maps to `identity.me.read`, and the Authorizer refuses it to break-glass sessions by name. Migration `00017` adds the kinds of notices to the check on `inbox_items.kind`; `inbox_items.agent_id`, filled in from each item's subject, with an index on open items by agent; and `inbox_dismissals`, append-only, whose trigger refuses the dismissal of work, of an item that someone handled, of a copy addressed to someone else, and by anyone but a person. `hack/db/schema_checks.sql` checks it.
- **The read** (`listInboxItems`, `Inventory.Inbox`): the open items addressed to the caller, and to the roles that their session or token holds now, that they did not dismiss, newest first, a page at a time. One query decides, inside a `CASE` that rejects first what the reader may not see, as `ListAgents` does:

  | Item | Listed only when |
  | --- | --- |
  | About an agent | The reader sees the agent: every agent with `inventory.view` on all, only the active ones with the user role's grant |
  | About an agent, a review or an ownership transfer | It has its agent |
  | A request to enable tooling | It has its agent, and the reader holds `catalog.view` |
  | About a catalog entry | The reader holds `catalog.view` |
  | About an audit event | The reader holds `audit.events.read` on every event, which the owner role's own grant is not |
  | About any other kind of subject | Never, until a plan adds its rule |
  | A proposal to validate, a review to sign off, a request to enable tooling | The reader is not, and never was, the agent's primary owner or one of its delegates, and created neither the agent nor its use case; for a sign-off, the reader did not complete the review; for a request, the reader did not make it (HUM-04) |

  The permissions come from the Authorizer, so a token's scopes and a break-glass session's limits apply, and the caller needs `identity.me.read`. The read runs under part 6b's statement timeout of 1 second, and a read that runs out of time answers `unavailable`.
- **The notices.** The advisory committee's decision on a proposal puts a notice in its primary owner's inbox: `agent_changes_requested`, `agent_rejected` or `agent_validated` (T4 to T6). White Tower's automatic suspension puts `agent_suspended` in the inboxes of the advisory committee and of the operators, one item for each role (T11): a person who holds both sees both. A rejection or a retirement takes the agent's open `tooling_request` items out of the inbox, by agent.
- **The owner's reminder.** A reassignment or an accepted transfer gives the former primary owner's open `review_due` item to the new one, in `makePrimary`, before the version. The advisory committee's item past the due date stays.
- **Dismissals** (`dismissInboxItem`, `Inventory.Dismiss`). A person takes a notice out of their own inbox; everyone else it reaches keeps their copy. The dismissal reads the item with the inbox's own query, so whoever may not list an item is refused word for word as for one that does not exist (`not_found`). Work is refused (`conflict`), and so are a break-glass session and a token without `identity.me.read` (`forbidden`). Its one write inserts the dismissal, with the time from the application's clock, and records `whitetower.inbox.item_dismissed.v1`, with the person as its actor and the notice's agent as its subject. A notice dismissed already records nothing again. The dismissal takes no lock but the row it inserts.
- **DC-4's notice of a grant.** Creating a service account with the steering, advisory or operator role puts a `role_granted` notice in the steering committee's inbox, in the creation's transaction, about the `whitetower.service_account.created.v1` event that records it, which steering reads (`getAuditEvent`). The audit writer gains `RecordID`, which returns the ID of the event it records; `Record` calls it.
- **One event type of the core,** `whitetower.inbox.item_dismissed.v1`, with its schema, example, catalog entry, facts rule and line of the golden file.
- **ST-90**, in the security test catalog: an inbox lists no item its reader may not see, and nobody reads or dismisses another person's copy, dismisses work, or dismisses anything from a break-glass session.

**Tests:**

- Each kind that P1-04 and P1-16 write is in the inbox of the principal or the role it names, and in no other, and leaves it once handled: a proposal, an ownership transfer, a sign-off, a reminder, a catalog entry and a request to enable tooling.
- ST-90: a user who sees only active agents; tokens with and without `inventory.view`, `catalog.view` and `audit.events.read`; a delegate, a former delegate and the creator of the use case of a proposal; a delegate, and whoever completed a review, asked to sign it off; the requester and a delegate of a request to enable tooling; a reader whose session lost the role; a service account and a break-glass session that hold the role; and an item about a kind of subject that no rule knows. With each rule of the query broken on purpose, the test failed.
- Pages newest first, ties by ID; a read behind a lock of the whole table, refused as having run out of time.
- The notices of T4 to T6 and T11, counted by a test double of `StateVersions` as their transaction takes its version, so that a notice written after the version fails the test; a suspension that does not happen writes none; a rejection and a retirement take the agent's requests out of the inbox and leave them pending; the reminder follows a reassignment and an accepted transfer, before the version.
- Dismissals: each person's own copy, the event and its time from the clock, and a second dismissal that records nothing; each refusal, recording nothing, with the words of a missing item for whoever may not see one (ST-90); and the database's refusals, with the kinds that the inventory shows as dismissible being those that the database lets a person dismiss (ST-90).
- DC-4: a notice for each service account created with the steering, advisory or operator role, and none for others; `RecordID` returns the ID that the log stores.
- Migration `00017` gives the items written before it their agent.
- Through the API: the members of `InboxItem`, pages and a bad cursor, the dismissal and its repetition, and the problems of work, someone else's item, a break-glass session and a token without `identity.me.read`.

**Differences from the plan:**

- Step 10 names email (Could) and outgoing webhooks (API-05, Could): neither is built (the maintainer's decision of 2026-12-02).
- The notices of T7 and T8, which part 4c left to this pull request, wait for P1-06: nothing fires them until then, and on the paths that would, the edit and T6 or T13, the transaction already holds the version head (the review's decision of 2026-12-02).
- The kind `setting_changed`, which the row's mention of P1-17 implies, comes with P1-17 pull request 3, as its step 4 says.

**Follow-ups:**

- Email through SMTP, and outgoing webhooks (API-05): each a new path out of the deployment, which needs entries in the threat model first.
- A retention of notices: a notice stays until each person it reaches dismisses it, so someone who gains a role sees every notice of that role that nobody dismissed for them.
- P1-16: a job that declines, in batches and off the agent's locks, the pending requests to enable tooling of agents that were rejected or retired.
- P1-06: the notices of T7 and T8 to the primary owner, written before the version head is taken, or by a job off the head.
- P1-17 pull request 3: the kind `setting_changed`, in a migration that also gives it to the trigger `check_inbox_dismissal`, and in the inventory's `dismissible`; and `audit.Writer.RecordID`, to name the change's event.

### 2026-12-03: bulk import (PR 8)

**Decisions of 2026-12-03.** The agent of pull request 8 proposed a design before writing code, and the maintainer and the review decided:

| Question | Decided by | Decision |
| --- | --- | --- |
| How many pull requests | The maintainer | One, in commits by area, each built and tested |
| A request or a job | The review | A request: it runs the whole import and answers each agent's outcome. The caller's authorization stays live, and the request's ID links the import's event to each agent's |
| The operation | The review | `importAgents`, `POST /agents/import`, with the file as a body of `application/yaml` only, and an optional `dryRun`, false by default. It maps to `agent.propose`: no new permission |
| The answer | The review | Each agent's slug, outcome (`created`, `updated`, `unchanged` or `refused`), ID, the members that an update changed, the offer of its ownership and the problem that refused it; never the whole agent |
| The file and its reader | The review | A reader of its own over `yaml.Node`, with the format of `ImportedAgent`. It refuses anchors, aliases, tags, duplicate keys, unknown members, nulls, values of the wrong type, NUL characters and nesting deeper than the format's. A refusal names the agent's position, the line and the member, but quotes a member's name only when it is one of the format's own: an unknown member and a label key are named by their line alone, so that nothing a client wrote is echoed back (T-10). A test keeps the reader's members equal to the schema's |
| The bounds | The review | 500 agents, the listener's 1 MiB, 30 seconds to send the file and two minutes for the whole import. A gate of one import or dry run per caller and two per replica is taken before the body is read |
| What refuses the whole file | The review | Every rule that needs nothing but the file, for every agent, before anything else |
| An agent whose slug exists | The review | Patch semantics: the members that the file gives replace the agent's, and the others keep their values, as `editAgent` keeps them. Edit's checks in Edit's order; an agent that the file does not change opens no transaction; the new refusal "an agent's kind never changes" |
| Owners named by email | The review | An exact match on `principals.email`, at most two, then `canOwn`, and one refusal for every failure, in the same words. Nobody becomes an owner except through a transfer they accept: an import never reassigns, even for a caller who holds `agent.ownership.reassign` |
| References to use cases | The review | By `useCaseId` only |
| What the audit log keeps | The review | One new core event type, `whitetower.inventory.imported.v1`: the actor, `dry_run`, `file_sha256` and the number of agents, without a subject. It is recorded in a transaction of its own, after the whole file passed its checks and, for an import, once it holds the imports' lock, before it reads or writes any agent; an import that cannot be recorded is refused. Dry runs are recorded too. The email addresses never reach an event or a log |
| How many agents per transaction | The review (the halt path) | One, through exactly the writers of `proposeAgent`, `editAgent` and `requestOwnershipTransfer`: within the design note's "at most 100", and the least time on the version head |
| The selector halts' lock | The review (the halt path) | The rule of `govstate.SelectorHaltsLock`: a transaction that creates an agent, or changes its labels or its risk tier, takes its shared form first, after the checks of the caller that need no lock. An offer of ownership, or an edit of other members, does not take it |
| One import at a time | The review (the halt path) | A session-level `pg_try_advisory_lock` on a session of its own (`db.Connect`), in the one-key form, under the named key `importLock`. An import beside another is refused with `rate_limited`; the session is pinged before each agent, and the import stops if it was lost; the lock is let go of, and the session closed, on every path. Dry runs do not take it |
| A failure midway | The review | The import stops: no partial answer. An error answers `internal`, logged under the request's ID with the agent at which the import stopped, or `unavailable` with `Retry-After` at the deadline. Importing the same file again finishes it |
| T7 after an edit of the harness | The review | As `editAgent`: the import changes no lifecycle state itself |
| The caller during a long import | The review | Before the first agent, then at most once a second on the inventory's clock, the import authenticates its request again, through a check that rest's `authenticate` middleware puts in the context; the inventory never holds the credential. A credential revoked, expired or signed out, or an inactive principal, answers `unauthenticated`, and roles that no longer allow `importAgents` answer `forbidden`, as a new request would |
| A security test | The review | ST-91, of the kind `integration`, since the catalog's check reads one kind per entry; the reader's fuzz test carries its marker too |

**What pull request 8 builds:**

- **The contracts.** The operation `importAgents` and the schemas of the file (`AgentImport`, `ImportedAgent`) and of the answer (`AgentImportResult`, `AgentImportOutcome`, `AgentImportTransfer`, `AgentImportProblem`). The authorizer maps the operation to `agent.propose`, which break-glass sessions, users, auditors and tokens without the scope lack. The event type `whitetower.inventory.imported.v1`, with its schema, example, catalog entry, facts rule and line of the golden file. `CreateAgent` takes the agent's source, `registered` for a proposal and `imported` for an import, and new queries find an agent by its slug, find the active people who hold an email address, and take and let go of the imports' lock. ST-91 in the security test catalog. No migration.
- **The reader** (`readImport`): one document of UTF-8 text, at most 1 MiB, a mapping of `version: 1` and 1 to 500 agents, each read strictly as the decisions say, then checked as a proposal would check it, in its words (`NewAgent.draft`, which `Propose` now shares). An owner's address that cannot be one, and a slug twice, refuse the file. A file names a vendor or a framework for every agent, the agents that it edits too.
- **The import** (`Inventory.Import`). In order: the caller's checks (`mayPropose`, which `Propose` now shares), the deadline, the gate of imports, the file read and checked whole, the imports' lock for an import, the event, then each agent in the order of the file, after the ping of the lock's session and, when due, the check of the request.
  - **An agent whose slug is new** is checked first: its data categories, its use case, the person that its email names, and the caller's right to offer its ownership, so that an agent whose offer would be refused is not created. It is then proposed by `propose`, the write of `Propose`, with the source `imported`, and its ownership is offered by `requestTransfer`, the write of `RequestTransfer`, in a transaction of its own. An address that names the caller offers nothing.
  - **An agent whose slug exists** is read without a lock, then checked as Edit checks it: a caller who may not see it gets the words of a slug that a proposal finds taken, then `mayEdit`, then `checkEdit` (Edit's checks after the version, which Edit now shares), then the kind. Only the members that differ from the agent's are edited, by `edit`, the write of `Edit`, at the version that the import read, so that the edit takes the selector halts' lock only when they hold the labels or the risk tier. Its ownership is offered when its email names someone other than its primary owner and the recipient of its pending transfer, with the refusals of `requestOwnershipTransfer`, checked before the edit. A refusal of the offer once the agent is imported, which only a race allows, is the offer's outcome, and a refusal about the person keeps the words of an address that names no one.
  - **A dry run** makes the same checks and reads, writes nothing, takes no lock, and gives no ID of a transfer.
- **The halt path.** Every refusal of an agent comes from plain reads before its transactions take any lock. Each transaction holds one agent, takes the selector halts' shared lock only as `Propose` and `Edit` do, and takes the version head as one proposal or one edit does. An offer writes its recipient's inbox in a transaction that takes no version. The imports' lock is nothing that a halt takes.
- **Through the API.** A strict middleware, inside `authorize`, refuses a body not sent as `application/yaml` and gives the client 30 seconds to send it. A body over the listener's bound answers `payload_too_large`, and one that does not arrive in time `bad_request`. The answer gives each refusal as the code and the detail of the problem that the API's own operation answers. The errors reference widens `bad_request`, `rate_limited` and `unavailable`.

**Tests:**

- The reader: a file with every member and one with only those it must give, as a proposal and as an edit read them; each refusal of the format, at its position and line, and never echoing what the file wrote (ST-91): text that is not UTF-8, no document or two, YAML that does not parse, anchors, aliases and an alias bomb, tags, nulls, numbers, booleans and dates for text, deeper nesting, unknown members, members and label keys twice, NUL, a huge text, a missing member, a malformed use case, owner's address, slug, kind or risk tier, neither a vendor nor a framework, 501 agents and a slug twice; a file over 1 MiB; the reader's members, requirements and bound against the OpenAPI document's; and a fuzz test with ST-91's marker, seeded with deep nesting, an alias bomb, anchors, several documents, duplicate keys, huge scalars, nulls, bytes that are not UTF-8 and a byte order mark, run for 60 seconds.
- The import: three agents proposed as drafts of the importer, with the source `imported`, a version each, one offered to the person that its email names, whose inbox holds the offer, and none for an address that names the caller; the import's event, with its digest, and every event under the request's ID, none holding an address. Importing the same file again: every agent unchanged, the offer pending, and no new version, change or offer. An edit of the members that differ, keeping those that the file leaves out. Each refusal in the words of the API's own operation, compared with what it answers (ST-91): another owner's agent, a retired agent, the use case of a proposed agent, a kind changed, a rejected or missing use case, a category the setting lacks, a pending transfer to someone else, and an address that names no one, two people, an inactive person, a user, or a person only in another case, all in the same words; nothing of a refused agent changes, while the file's other agent is imported. An operator who also holds the owner role edits another's agent and offers it to no one (ST-91). A dry run that writes nothing, names no one and says what the import then does. Every caller but a person with the owner role, a token without the scope and a break-glass session among them, refused before the file is read (ST-91). An import refused while another holds the lock, beside a dry run that runs and a malformed file refused as such, then the import once the lock is free; the gate of imports. An import that fails at its second agent, keeps the first, and is finished by the same file; one that runs out of time. The request checked once while the clock stands still, and an import stopped by the third check, one second of the clock per agent, keeping the agents before it. While another session holds the selector halts' lock and an agent's row, an import of refused agents answers at once, and an edit of the name does not wait, while a creation and an edit of the labels wait (ST-91). Offers that write the inbox in transactions that take no version.
- Through the API: each member of the answer, a dry run without IDs, a refusal's problem, and an agent read back with its source and its pending transfer; another type than YAML, an anchor, an unknown member named by its line alone, a file over 1 MiB, and the user role refused (ST-91); and an import stopped before its first agent by a revoked session or a credential that names someone else (`unauthenticated`), or a token whose scopes no longer allow it (`forbidden`), having imported nothing (ST-91).

**Differences from the plan:**

- Step 11 names references to use cases and owners by email: use cases are named by ID, since they have no key that people read and their titles are not unique.
- A file names a vendor or a framework for every agent, the agents it edits too, which `editAgent` does not ask: the import checks the whole file before it reads which agents exist.

**Known limits:**

- White Tower does not check `email_verified`, and email addresses are unique nowhere, so an address resolves to whoever holds it at the identity provider. The transfer still needs that person's acceptance, and an address that two people hold is refused.
- Each import of a file offers again a transfer that its recipient declined.
- A dry run tells whether an address names exactly one active person with the owner role, and whether that person is the agent's primary owner or the recipient of its pending transfer, without naming them. Dry runs are recorded in the audit log, as imports are.
- Checking the request again slides a session's idle expiry, as any request does.

**Follow-ups:**

- P1-03: keep the identity provider's `email_verified`, and resolve only verified addresses.
- P1-11: `wtctl import`, through `importAgents`. P1-10.2: the console's upload of a file.
- Delegates named by email in the file.
