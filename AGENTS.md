# AGENTS.md

How coding agents implement White Tower's plans. Read it all before your first part, and the [work queue](#work-queue) before each new one.

White Tower is an open-source, self-hosted control plane that governs AI agents: an inventory of agents, their identities, policies distributed to enforcement points, a tamper-evident audit log and a kill switch. The [README](README.md) and the [requirements](docs/requirements/mvp-requirements.md) say what it is for.

## How the work flows

1. You implement **one part** at a time: the next one in the [work queue](#work-queue), or the one the maintainer names. A part is one pull request: a plan step, or a coherent piece of one.
2. You push it on its own branch, and write a [handoff report](#handoff-report).
3. A reviewer judges the part, as [How parts are judged](#how-parts-are-judged) describes. You fix what the review asks, on the same branch.
4. The maintainer opens the pull request and merges it. Only then does the next part start: never build on a part that is not merged.

## Rules you never break

- **Language.** Everything in the repository is in English: code, comments, commits, documents, handoff reports. Talk to the maintainer in Spanish.
- **Branches.** Branch from an up-to-date `main`: `feat/<plan>-<topic>` (for example `feat/p1-02-ingestion`), `fix/<topic>` or `docs/<topic>`.
- **Commits.**
  - Follow Conventional Commits, scoped by plan, for example `feat(P1-02): ingestion from modules` or `fix(P1-02): ...`. The body says what changed and why.
  - Sign off every commit with `git commit -s`, and keep the git identity the repository is configured with.
  - Never credit an AI tool: no `Co-Authored-By` line, no "Generated with" line, in commits or anywhere else.
- **What you never commit.** `docs/research/` is local material: stage with `git add -A -- . ':!docs/research'`. No scratch files, no debug output.
- **What you never do with the repository.** Push your branch, and nothing more:
  - never push to `main`, merge, or open or close pull requests unless asked;
  - never create tags or releases: there is none before the MVP;
  - force-push only when the maintainer agrees, and with `--force-with-lease`.
- **Contracts.**
  - `api/proto`, `api/manifest` and `api/policy` change only as the plan or an accepted RFC says.
  - `api/events` too, except the new event types of the core that a plan's state changes need ([Audit events](#audit-events)).
  - `api/openapi` changes come first, before the code that serves them.
  - If a change you need is not written down, stop and ask.
- **Generated code** is never edited by hand: run `task gen`. That covers `internal/api/rest/gen`, `pkg/apiclient`, `pkg/moduleapi`, `internal/<domain>/<domain>db` and `web/src/api/schema.gen.ts`.
- **Controls.** Never weaken one to get a change through:
  - no skipped or deleted tests, and no lowered thresholds;
  - no edits to CI workflows, to the exclusions of `.golangci.yml`, to rulesets or to `CODEOWNERS`;
  - a `//nolint` needs a comment that says why.

  When a check fails, fix the cause.
- **Scope.** Do the whole part, and nothing else. No drive-by refactors and no reformatting. Anything the part needs outside its scope goes in the handoff report, as a follow-up.
- **Secrets.** None in code, tests, logs or documents. The only development keys are those in `deploy/compose/dev/secrets`.
- **Dependencies.** A new one needs a written justification in the handoff report:
  - what it does, and why neither the standard library nor an existing dependency is enough;
  - how well it is maintained;
  - that its license is compatible with Apache-2.0.
- **Docker.** Database tests start their own containers and remove them.
  - Never stop, remove or change containers, volumes or databases you did not create. That includes other projects' (this machine may run other PostgreSQL servers) and the development stack's volume, `whitetower-dev_postgres-data`.
  - If Docker was not running, start it for the tests (`docker desktop start`) and stop it afterwards.
- **Stop and ask** in any of these cases. A question costs less than a rewrite.
  - The plan is ambiguous.
  - A contract or a requirement would change.
  - The part needs code outside its scope.
  - A test fails and you cannot explain why.
  - A design choice has trade-offs that no plan, ADR or RFC settles.

## Where the truth lives

| What | Where |
| --- | --- |
| What to build, step by step, and what is already done | The plan and its progress notes, `docs/plans/phase-1/P1-xx-*.md`; statuses in [`docs/plans/README.md`](docs/plans/README.md) |
| Requirements, by ID | [`docs/requirements/mvp-requirements.md`](docs/requirements/mvp-requirements.md) |
| Architecture, domain model, lifecycle | [`docs/architecture/`](docs/architecture/) |
| Decisions | [`docs/adr/`](docs/adr/README.md) |
| Module contracts | [`docs/contracts/module-contract-v0.1.md`](docs/contracts/module-contract-v0.1.md) and `api/`; their changes in [`docs/rfcs/`](docs/rfcs/README.md) |
| Threats, and the security tests each plan owns | [`docs/security/threat-model.md`](docs/security/threat-model.md), [`docs/security/security-tests.md`](docs/security/security-tests.md) |
| Packages, import rules, test helpers | [`docs/development/internals.md`](docs/development/internals.md) |
| Tools and everyday tasks | [`docs/development.md`](docs/development.md) |
| Contribution and governance | [`CONTRIBUTING.md`](CONTRIBUTING.md), [`GOVERNANCE.md`](GOVERNANCE.md) |

## Work queue

Take the first part that is not done.

| # | Part | Notes |
| --- | --- | --- |
| 1 | P1-05 pull request 4: client helper, design note and runbook (step 9; the helper and vectors of step 10; the acceptance tests) | Pull request 3 is merged (#170): the token endpoint, the gate, the access tokens and the module API's verifier. Pull request 4 is the plan's last Must, as [P1-05's table](docs/plans/phase-1/P1-05-agent-identity-and-credentials.md#progress-notes) lists it: a Go helper in `pkg/` that signs client assertions and caches tokens, refreshing them early, with the test vectors that P1-09's Python helper shares; the design note on per-task tokens (step 9), in `docs/architecture/`, which reserves the claim names that Phase 2 builds on; the runbook of the token keys, their rotation and the emergency withdrawal with `whitetower keys withdraw`, whose key goes after `--`; and the acceptance tests: a key rotation under load that no client which refreshes notices, and a p95 of at most 100 ms at 1,000 agents refreshing every 4 minutes. The helper never sends `scope`, and retries `temporarily_unavailable` (429 and 503) after its `Retry-After`. The helper is a public package that agents import: like `pkg/auditverify`, it should import nothing of `internal/`, so that a fault in the core is not repeated in it and an agent builds without the core; the vectors prove that the two agree. Propose the helper's API, and where the load test runs and how it measures, before you build. The nightly long fuzzing run of step 10 needs a CI workflow, which is the maintainer's: name it as a follow-up. |
| 2 | P1-07.1 pull request 2: generated code, authentication and authorization (steps 1 and 2) | Can run alongside row 1. P1-05 pull request 3 (#170) brought the verification of access tokens: `moduleapi.Tokens` and `moduleapi.CallerFrom`. This part keeps the rest of step 2, as [P1-07.1's progress notes](docs/plans/phase-1/P1-07-module-registry-and-api/P1-07.1-module-api-and-governance-state.md#progress-notes) of 2026-12-10 say: the scope of each kind of caller, where an enforcement point inside an agent serves only that agent and a module instance only the agents bound to its module; the event types that its module's approved manifests declare; and the `enforcement-point` capability for `ReportTooling` and `ReportDefinitions`, any other call refused whole with `PERMISSION_DENIED` (CORE-2). The bindings come with pull request 5, so until then a module instance serves no agent: read its scope through an interface that pull request 5 implements, never through a placeholder that allows. Step 1: the Go server and client exist already (`pkg/moduleapi`); the Python client for P1-09 needs a code generator that runs without a network, so justify any new tool as a dependency. Propose before you build: what each call reads to authorize its caller, and how, so that the module API takes no lock and adds no bottleneck to the halt path (NFR-03, NFR-24). A Watch stream ends when its token's credential is revoked, which pull request 5 builds ([P1-07.1's progress notes](docs/plans/phase-1/P1-07-module-registry-and-api/P1-07.1-module-api-and-governance-state.md#progress-notes) of 2026-12-11). |
| 3 | P1-06: policy model and distribution | P1-04's agents and their API are merged. Split it into parts first. Its RFC-0002 parts (the catalog file and the Cedar schema in each bundle, the seeded `wt-catalog`, the check of `@rule` statements) build on P0-03 step 12, which is done: `test/conformance/profile` holds the reference generator and check of usage rules. The core reuses them, and the kit's bundle verifier, by moving them into `internal/` as P1-16 pull request 3 moved the canonical JSON and the tooling package, never by writing them again ([internals](docs/development/internals.md#the-core-reuses-the-kits-reference-implementations)); a merged catalog entry is never in a catalog file ([P1-16's progress notes](docs/plans/phase-1/P1-16-mcp-servers-tools-and-models.md#progress-notes) of 2026-12-02). Build the rest first, behind the interfaces that P1-16 implements. It implements P1-04's `AgentPolicies`, as a plain read that waits for no row lock, and asks for T7 and T8 through `SystemTransition` when it activates or retires an agent-specific policy ([P1-04's progress notes](docs/plans/phase-1/P1-04-inventory-and-lifecycle.md#progress-notes) of 2026-11-17). No inbox write runs while a transaction holds the version head, so the notices of T7 and T8 to the agent's primary owner, which P1-04 pull request 7 left to it, are written before the head is taken or by a job off it ([P1-04's progress notes](docs/plans/phase-1/P1-04-inventory-and-lifecycle.md#progress-notes) of 2026-12-02). Its writes of the governance state follow [P1-08's design note](docs/plans/phase-1/P1-08-kill-switch.md#progress-notes), section 2: every row locked before the version, and rebuilds in chunks of at most 100 agents, one job at a time. |
| 4 | P1-03 fix: verified email addresses | Can run alongside: it builds only on what P1-03 and P1-04 built. Sign-in stores the `email` claim whatever `email_verified` says (`internal/authn/oidc.go`), and the bulk import resolves an owner's address to the one active person who holds it (`PeopleByEmail`). A person who gives a lax identity provider an address that is not theirs can then receive, and accept, the transfers that an import offers to its holder, while that holder has not signed in ([P1-04's progress notes](docs/plans/phase-1/P1-04-inventory-and-lifecycle.md#progress-notes) of 2026-12-03, known limits). Propose before you build: where the verification is kept, which takes a migration; what SCIM's addresses count as; and what a provider that sends no `email_verified` claim gets, since some never send one. The import then resolves only verified addresses, and refuses the others in the words it gives today. On a `fix/<topic>` branch. |
| 5 | P1-02 fix: the locks of the audit partitions | Can run alongside: it depends on no feature plan, and lands before P1-08 step 2. As [P1-08's design note](docs/plans/phase-1/P1-08-kill-switch.md#progress-notes) says (section 2), `ensure_audit_partitions` creates each new partition as a table and attaches it, and `drop_audit_partition` drops with a short `lock_timeout`, retried at its next run. On a `fix/<topic>` branch. |
| 6 | P1-02 pull request 8: evidence bundles (step 11; AUD-10, ST-87) | Can run alongside: it builds only on what P1-02 and P1-03 built. [Step 11 of P1-02](docs/plans/phase-1/P1-02-audit-log.md#11-evidence-bundles-aud-10) designs it, and the plan's [progress notes](docs/plans/phase-1/P1-02-audit-log.md#progress-notes) of 2026-10-27 say why: AUD-10 became a Should. The OpenAPI operation comes first. It lands before row 8, whose audit commands use it. |
| 7 | P1-17: settings, in three pull requests (ST-84, ST-85) | Can run alongside: it needs only P1-01 to P1-03, and P1-04's inbox, which the notifications of its pull request 3 need, is merged (#160): [P1-17's progress notes](docs/plans/phase-1/P1-17-settings.md#progress-notes) of 2026-12-02 say what it built for step 4. The registry is a platform package, which imports nothing above it, so the audit writer and the inbox reach the store through interfaces that `cmd/whitetower/main.go` wires. Its three operations replace the placeholder `manageSettings` of `internal/authz`. The `settings` table already exists in `00001_init.sql`: give `updated_at` from `clock.Clock` and `updated_by` from the caller, never from the column defaults. The new core event type follows [Audit events](#audit-events). It registers P1-16's three keys on P1-16's behalf, as its step 6 says: `lifecycle.review_unused_tooling_days`, `catalog.pending_entries_per_agent` and `catalog.redaction_rules`. The catalog already checks each value where it reads it (`internal/catalog/usage.go`, `bound.go` and `redaction.go`; [P1-16's progress notes](docs/plans/phase-1/P1-16-mcp-servers-tools-and-models.md#progress-notes) of 2026-12-01 and 2026-12-02): register those rules, and reuse those checks as the validators rather than writing them again. All three notify the steering committee (step 4, DC-11). The catalog's writers read `catalog.redaction_rules` `FOR SHARE`, so a change waits for the reports under way; its effect may wake the job `catalog-redaction`, which otherwise applies a change within a minute. |
| 8 | P1-11, first part: skeleton, login and audit (steps 1, 2 and 7; ST-57 to ST-59) | Can run alongside rows 1 to 3: it needs only P1-03 and P1-02. Split P1-11 into parts first. `wtctl` has only `version` today. A keychain library is a new dependency. Build on `pkg/auditverify`, and on the evidence bundles of row 6 for `audit evidence` and `audit verify --evidence`; the API serves no consistency proof and no JSON Lines export yet, so ask before adding an operation. |
| 9 | P1-10.1: console foundations (ST-54, ST-56) | Can run alongside. Create `docs/plans/phase-1/P1-10-web-console/P1-10.1-foundations.md` with its pull request table. Check what P1-01 built in `web/`. Every string in English and Spanish. P1-10.0, the UX design, is the maintainer's, who gives its directions when the console's turn comes (2026-10-29): build the foundations without guessing at it, and ask when a choice needs it. |
| 10 | P1-12.2 pull request 3: PostgreSQL reference setup (step 4) | Can run alongside: it depends on no feature plan. The setup replicates synchronously to any one of its two standbys, so a failover keeps committed halts, and one standby that stops answering never makes a commit wait ([P1-08's design note](docs/plans/phase-1/P1-08-kill-switch.md#progress-notes), section 10). |
| 11 | P1-12 fix: the Helm chart signs in | Can run alongside: it depends on no feature plan. The chart has the fault that the Compose stacks had ([P1-12's progress notes](docs/plans/phase-1/P1-12-packaging-and-deployment.md#progress-notes) of 2026-10-30 and 2026-11-02): values for `auth.oidc.discovery_url`, the scopes, `auth.oidc.ca_file` and the shared state key's secret, which the ConfigMap and the Deployment pass on, and an egress rule of the NetworkPolicy to the identity provider. P1-05 pull requests 2 and 3 (#168, #170) mount the token key Secret whole and require `machineIdentity.issuer` and `machineIdentity.trustDomain`: keep them. On a `fix/<topic>` branch. |
| 12 | P1-03 pull request 7: the erasure of a person (step 13; HUM-09, ST-88) | The emergency revocation, which edits the same sessions and tokens, is merged (#129); it builds only on what P1-03 built. [Step 13 of P1-03](docs/plans/phase-1/P1-03-human-identity-and-access.md#13-erasure-of-a-person-hum-09) designs it. The OpenAPI operation comes first; the new core event type follows [Audit events](#audit-events), and the status of an erased principal takes a new migration. |
| 13 | P1-12 fix: the evaluation seed's data categories | Can run alongside: it depends on no feature plan. `deploy/compose/eval/seed/seed.sql` gives agents and use cases data categories that the setting `inventory.data_categories` lacks (`support_history`, `financial_records`, `market_data`, `public_docs`), so the inventory refuses any edit of them through the API. Give them categories of the setting, and check with a test that every seeded category is one. Found in the review of the P1-04 label fix (2026-10-29). On a `fix/<topic>` branch. |
| 14 | P1-01 fix: the console's Node version | Can run alongside: it depends on no feature plan. `web/package.json` accepts Node 22.12.0, but the console's tests fail on it: undici 8.12.3 calls `zlib.createZstdDecompress`, which that Node lacks. Raise `engines` to what the console's dependencies need (their own `engines` fields), and check `.nvmrc` and `docs/development.md`. Found in the review of the sign-in fix (2026-11-02). On a `fix/<topic>` branch. |
| 15 | P1-16 follow-up: the pending tooling requests of rejected and retired agents | Can run alongside: it builds only on what P1-04 and P1-16 built. A rejection (T5) or a retirement (T14) takes the agent's open `tooling_request` items out of the inbox and leaves its requests pending, which the catalog refuses to approve ([P1-04's progress notes](docs/plans/phase-1/P1-04-inventory-and-lifecycle.md#progress-notes) and [P1-16's](docs/plans/phase-1/P1-16-mcp-servers-tools-and-models.md#progress-notes), 2026-12-02). A job of the catalog declines them, outside the transitions' transactions: at most 100 requests per transaction, never under the version head, with the locks in the order that `lockAgentWrites` documents. Propose before you build it: a decided request names the person who decided it (`tooling_requests.decided_by`), and `whitetower.tooling.request_declined.v1` a human actor, so a decline by White Tower needs a migration and either a change of that event's schema or a new event type, which the review decides. |

After these rows, follow the dependencies in [`docs/plans/README.md`](docs/plans/README.md): P1-10.4 after P1-10.1; the rest of P1-07 after P1-07.1 pull request 2, P1-07.2's first pull request included, which wires the tooling reports ([its progress notes](docs/plans/phase-1/P1-07-module-registry-and-api/P1-07.2-mock-module-kit-and-load-test.md#progress-notes) of 2026-12-02); P1-16 pull requests 4 and 5 after P1-06; then P1-08, P1-16 pull request 6, P1-09, P1-15 and the rest of the console and the CLI. P1-07 and P1-09 are XL: split each into its subplans first.

Reserved for the reviewer:

- **Designs on the halt path:** P1-08, the kill switch, organization-wide blocks (P1-16 step 7), and any change to the watch stream, leases, halts, blocks or the fleet record (P1-07 steps 5 and 6). The design note in [P1-08's progress notes](docs/plans/phase-1/P1-08-kill-switch.md#progress-notes) was accepted on 2026-10-20. It binds those parts and every plan that changes what enforcement points see, and where a plan says less or otherwise, the note decides; a change to it is the reviewer's, before any code that departs from it. The halt path must never become a bottleneck (NFR-03, NFR-24), even when the whole fleet halts at once with 500 blocks active.
- **New ADRs and RFCs:** drafted only when the maintainer asks.

### Plans in several parts

If the plan has no table of pull requests in its progress notes, your first part adds one, like P1-02's: a row per pull request, with its steps and its status.

An XL plan is split into subplans before it starts (the [plans index](docs/plans/README.md#how-the-plans-work)). Its first part creates the subplan files, in a folder named after the plan, each with its own table of pull requests, and the plan file becomes their overview.

- Keep each part reviewable: about 800 changed lines at most, generated code aside.
- Each part leaves `main` working.

## How to implement a part

1. Update `main` (`git switch main`, then `git pull --ff-only`) and create your branch.
2. Read the plan, its progress notes and what they reference. Then read, in full, the code you will extend and its tests.
3. Write a short plan of your own, five to ten lines: the files you will touch, what you will add, the tests that will prove it. It opens your handoff report.
4. Contracts first: OpenAPI, event types, migrations. Run `task gen`.
5. Write the code in small steps, each built and tested before the next ([conventions](#code-conventions)).
6. Write the tests ([testing](#testing)), and the documentation ([documentation](#documentation)).
7. Run the [checks](#checks-before-you-hand-over), review your own diff as the reviewer will, then commit, push and write the [handoff report](#handoff-report).

## How the reviewer works, and how you should

The reviewer will check that you worked this way. These habits make the difference between a part that passes and one that comes back.

- **Read before you write.**
  - Follow the data through the code you change: where it comes from, who sets it, who reads it.
  - Search for what exists (`grep -rn`) before you add a helper, a type, a query or an error.
- **Verify, never assume.**
  - Check that a function exists, and its exact signature, before you call it: `go doc <package>.<Name>`, or the source in `$(go env GOMODCACHE)`.
  - Check a column, a default or a constraint in the migrations before you rely on it.
  - Check the names of generated code after `task gen`.
  - Run a command rather than guess its output.
- **Prove that your tests can fail.** Break the code on purpose, watch the test fail, then restore the code with an edit. Never restore with `git checkout -- <file>` or `git restore`: they also throw away your own uncommitted work.
- **Think about the hard cases**, because the code will meet all of them:
  - a restart, or a failure in the middle of a transaction;
  - two replicas at once;
  - an empty, huge, malformed or hostile input;
  - a clock in the past or the future;
  - the database or a module that does not answer.
- **Leave no trace.** Before committing:
  - delete scratch files, temporary tests and debug output;
  - check that `git status` shows only what the part changes;
  - read `git diff` line by line, the way the reviewer will.
- **Be honest in the report.** Say what failed, what you did not run and what you are unsure of. A skipped test did not pass. A claim the reviewer cannot reproduce costs more than a gap you admit.
- **Do not loop.** If a fix fails twice, stop: explain what you tried, and ask.
- **Spend effort where it counts.**
  - Read the plan step and the sections it references, not every document.
  - While you iterate, run one package or one test (`go test ./internal/audit -run TestName`); run the whole suite once, at the end.
  - Do not read back a file you just wrote.

### Pitfalls already met in this repository

| Pitfall | What to do |
| --- | --- |
| Code compared the application's clock with a time that PostgreSQL set. The tests, on a fake clock fixed in the past, passed one morning and failed from the next day on | Keep every decision on one clock, the injected `clock.Clock`. Store the times you will compare later yourself, never with `now()` |
| A sed replacement also changed the helper it meant to call, which then called itself | After a bulk edit, read every changed line |
| `git checkout -- <file>`, run to undo a test change, also removed a fix not committed yet | Undo with edits. Commit before risky experiments |
| A file read with the wrong encoding on Windows was reported as corrupt | Read text as UTF-8, and look at the bytes before you claim corruption |
| A test waited for a state that already held, then counted what a fake had recorded. The wait returned at once, and the count raced with the fake, so CI failed now and then (#149) | Wait for the event you then count, never for a state that may already hold |
| Database tests skip without Docker, and a local run looked green | Run them with Docker, with `-v`, and check that no `--- SKIP` appears |
| CI job logs need repository admin rights, which agents do not have | Read check results through `https://api.github.com/repos/J466Y/WhiteTower/commits/<sha>/check-runs`, and ask the maintainer for the log of a failed job |
| `git commit -F` read a stale message from a scratchpad that several agents share, and named another part | Write commit messages with `-m`, or with `-F` and a file in a temporary directory of your own (`mktemp -d`) |
| Two parts in parallel took migrations `00013` and `00014`, and the one with `00014` merged first. Goose refuses a migration older than the newest one a database has applied, and the readiness check compares only the newest version | Before you push, check that your migration's number is above the newest on `main`. If a part with a higher number merges first, merge `main` into your branch and renumber yours |
| The check that the public API has no breaking change runs on pull requests only. A part that added a value to a response's `enum` was green on its branch, and red once its pull request opened (#171) | Run `oasdiff breaking --fail-on ERR` against `main`'s `api/openapi/openapi.yaml` whenever you change the OpenAPI document, and give value sets that grow an `x-extensible-enum` |

## Code conventions

[`docs/development/internals.md`](docs/development/internals.md) holds the rules, and the linter enforces part of them. These are the ones agents miss most.

- **Imports.**
  - Domain packages, `internal/<domain>`, never import `internal/api`, `internal/server`, `internal/cli`, `internal/webui` or `pkg/`.
  - `internal/platform` imports nothing above it.
  - `pkg/auditverify` imports nothing of White Tower.
- **Wiring.** `cmd/whitetower/main.go` makes every dependency and passes it on. No global state: no package-level variables that change, no default registry and no default logger.
- **State changes** run in `db.InTx`, through its `Tx`, and write their audit event in the same transaction (`audit.Writer.Record`). Effects outside the database run in an `AfterCommit` hook.
- **SQL.**
  - Queries are written by hand in `internal/<domain>/queries/*.sql`, and sqlc generates their code into `internal/<domain>/<domain>db`. A new domain package adds its block to `sqlc.yaml`.
  - Migrations are new numbered files in `internal/platform/db/migrations`, and only move forward: never edit a merged one.
  - Grants go table by table. Append-only tables get the triggers, and the grants, that the existing ones have.
- **Time** comes from `clock.Clock` (see the first [pitfall](#pitfalls-already-met-in-this-repository)).
- **Errors** are wrapped with `%w`, and say what failed. What reaches a client names nothing internal ([errors reference](docs/reference/api-errors.md)).
- **Logs** go to the `slog.Logger` passed in. Values that a client chose pass through `logging.Sanitize`. Never log secrets, prompts or tool arguments.
- **Metrics** start with `whitetower_`, register on the registry that `main` makes, and never take a label value that a client chose.
- **Settings** are fields in `internal/platform/config`, each with a comment. Secrets are read from files, named by settings ending in `_file`. After changing settings, regenerate the reference: `go test ./internal/platform/config -run TestReferenceIsCurrent -update`.
- **Comments** say why, in full sentences, and every exported identifier has a doc comment. Match the density and the tone of the code around them.
- **Reuse before you add.**
  - Do not add a second helper that does what an existing one does.
  - Leave no type, function, parameter, variable or constant that nothing uses.
  - Add no abstraction with a single user, unless a test needs it.
- **Names** follow the code around them: same words for the same things, same patterns for constructors, options and errors.

### Audit events

A new event type of the core needs all of the following, in the same part:

1. `api/events/schemas/whitetower.<area>.<event>.v1.json`: the schema of its `data`. It refuses unknown members, and names people only by pseudonymous IDs (NFR-20).
2. `api/events/examples/whitetower.<area>.<event>.v1.json`: one complete, valid event.
3. Its entry in `api/events/catalog.json`: summary, emitters `["core"]`, subject, schema and example.
4. Its rule in the `rules` map of `internal/audit/facts.go`.
5. The golden file of the indexed examples, regenerated with `go test ./internal/audit -run TestEveryExampleIsIndexed -update`. Read its diff.

## Testing

- **Names.** Tests read as sentences about behavior: `TestTheSealerSealsEveryEvent`, `TestARollbackFailsTheConsistencyCheck`.
- **Structure.** Helpers call `t.Helper()`, and cases sharing a shape go in a table.
- **Coverage.** Test failures and refusals, not only the happy path: authorization, input validation, every error a caller can see.
- **Helpers** (details in [internals](docs/development/internals.md#writing-tests)):
  - `dbtest` gives a migrated PostgreSQL per test;
  - `clocktest` is a fake clock: wait for the code under test with `WaitTimers`, then `Advance`;
  - `golden` compares with files under `testdata`, rewritten with `-update`;
  - `resttest` serves the public API.
- **Determinism.** Never use `time.Sleep` to wait for something: wait on a condition, or drive a fake clock. A test must pass whatever the date.
- **Security tests.** A test that implements an entry of the [security test catalog](docs/security/security-tests.md) starts with the comment `// Security test ST-nn: <what it checks>`. `test/security` checks those markers.
- **Untrusted input.** A parser of input from outside gets a fuzz test, with seeds; run it for a while before you hand over: `go test -run '^$' -fuzz FuzzName -fuzztime 30s ./path`.
- **Races.** CI runs every test with `-race`. Without cgo you cannot run it locally, so guard shared state with the race detector in mind.

## Documentation

Update the documentation in the same part.

- **The plan's progress notes.** Add a dated section, `### YYYY-MM-DD: <part>`: what was built, the decisions taken, and any difference from the plan, with its reason. Update the part's row in the plan's table, and the plan's status in [`docs/plans/README.md`](docs/plans/README.md), for example "In progress (4 of 7 pull requests)".
- **Requirements** change only when the maintainer decides. The threat model changes only when the reviewer asks; if you think a trust boundary changed, say so in the report.
- **References.**
  - `docs/development/internals.md`, for a new package or rule;
  - the configuration reference, for new settings;
  - the API's descriptions, in the OpenAPI document;
  - a runbook, for anything an operator must do.
- **Style.** Write like the existing documents:
  - plain English, short sentences, active voice;
  - tables for sets of facts, lists for steps;
  - no em dashes, and no marketing.

## Checks before you hand over

These are the checks CI runs. Every one must pass, unless you name it in the report with the reason.

```sh
go vet ./... && go vet -tags e2e ./test/...
go test ./...                                   # Docker running; then check no database test skipped
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0 run ./...
go tool -modfile=hack/tools/go.mod task verify:gen    # if contracts, SQL or OpenAPI changed
GOTOOLCHAIN=go1.26.0 go build ./... && GOTOOLCHAIN=go1.26.0 go test ./<changed packages>   # the oldest supported Go
```

- **Console.** If you changed it, run `pnpm --dir web run lint`, `typecheck`, `test` and `build`. Every string goes in both English and Spanish.
- **Environment.** The maintainer works on Windows. Use the Bash tool's POSIX syntax, and forward slashes in paths.

## Handoff report

Write it in English, in your last message, ready to become the pull request's description:

```markdown
## <plan> pull request <n>: <title>

Branch `<branch>`, commits `<sha>` (signed off).

### Plan
<your five-to-ten-line plan, updated to what you actually did>

### What and why
**Plan step and requirements:** <for example P1-02 step 5, AUD-02; ST-10, ST-11>

### Design
<decisions taken, alternatives considered, and why this one>

### Reused and added
- Reused: <existing functions, types, queries and helpers this part builds on>
- Added: <each new file, type and exported function, with its purpose in one line>

### Tests and checks
- <each test, and what it proves>
- Commands run, and their results: vet, tests (database tests ran: yes or no), lint, gen, Go 1.26, console.

### Differences from the plan
<none, or each one with its reason; the plan's progress notes say the same>

### Follow-ups and open questions
<what is left, what you are unsure of>

### New dependencies
<none, or each one with its justification>
```

## How parts are judged

The reviewer rates each criterion pass, minor or blocking.

| Criterion | What is checked |
| --- | --- |
| Purpose | The part does what its plan step asks, all of it, and its acceptance criteria hold |
| Scope | Nothing beyond the part, and nothing of it missing; follow-ups are written down |
| Design | It fits the architecture, the ADRs and the contracts. It sits in the right package and layer, stays simple, handles failure, is secure by default, and adds no bottleneck to a hot path |
| Integration | It reuses what exists: no duplicate or overlapping helpers, no second name for one thing. It is wired in `main`, configured and documented, and its generated code is current |
| Cleanliness | No dead code, unused identifiers, commented-out code, leftovers or debug output; comments are accurate; tests are readable |
| Tests | Behavior is covered, failures and refusals included. The tests are deterministic, the database tests ran, and the security tests carry their markers. The tests fail when the code is broken |
| Documentation and honesty | Plan notes, statuses and references are current, and the handoff report matches what the branch holds |

**Blocking, whatever the rest:**

- a red check;
- a skipped test reported as passing;
- a contract change that no plan or RFC covers;
- a weakened control;
- a secret anywhere;
- AI attribution;
- `docs/research/` or scratch files committed;
- changes unrelated to the part.
