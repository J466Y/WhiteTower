# Internals: package layout and rules

This page is for whoever changes the core: where code goes, the rules it follows, and how to test it. The rules marked **enforced** fail `golangci-lint`, and with it CI; the others are for review. The [development guide](../development.md) covers the tools and the everyday tasks.

## Package layout

Dependencies point one way: from the commands to the listeners, the APIs, the domain packages and the platform.

```mermaid
flowchart LR
    cmd[cmd/whitetower] --> server[internal/server] --> api[internal/api/...] --> domain["internal/&lt;domain&gt;"] --> platform[internal/platform/...]
```

| Package | What it holds | May import |
| --- | --- | --- |
| `cmd/whitetower` | The server's commands; `serve` makes every dependency and hands it to what uses it | Everything |
| `internal/server` | The three listeners: TLS, HTTP/2, limits, the observer that logs, measures and traces every request, shutdown | The APIs, the console, the platform |
| `internal/api/rest` | The public REST API: the code generated from the OpenAPI document, its middleware, the problem details | Domain packages, the platform |
| `internal/api/moduleapi` | The module API of the module contracts, on ConnectRPC | Domain packages, the platform |
| `internal/api/oauth` | The OAuth endpoints of the machine identity: the key set of the access tokens (JWKS), which both the console and the machine listener serve, and, on the machine listener, the authorization server's metadata (RFC 8414) and the token endpoint, with its rate limits and its share of the database's connections | Domain packages, the platform |
| `internal/webui` | The embedded console | The platform |
| `internal/<domain>` | The domain, from plan P1-02 on: the audit log, identities, the inventory, the catalog of MCP servers, tools and models, policies, the module registry, the kill switch | The platform, the embedded contract files of `api/` |
| `internal/tooling` | What enforcement points report of an agent's tooling, as sections 4.10 and 6.11 of the module contracts define it: definition hashes, URLs as `url_host` reads and normalizes them, references and their string forms, EP-14's redaction, the transforms, a tool's record of `context.args` and the catalog file. No database: the catalog and the conformance kit both import it | The platform |
| `internal/platform/...` | What every part shares: configuration, logging, metrics, tracing, the database, background jobs, notifications across replicas, the clock, the authentication hooks, rate limits, health, the TLS of the listeners (`servertls`) and of the core's clients (`tlsclient`), the canonical JSON of section 4.10 of the module contracts and its reader of I-JSON (`canonical`), and the reader of module manifests of section 3.1 (`manifest`) | Other platform packages, `internal/version` |
| `internal/cli` | `wtctl` | The generated API client, the platform |
| `pkg/apiclient`, `pkg/moduleapi` | Generated code, public: the API client and the module API's types | |
| `pkg/auditverify` | Public: the verification library of the audit log, for `wtctl`, the API and auditors | Nothing of White Tower |
| `api/events`, `api/manifest`, `api/openapi`, `api/policy` | The contract files that the core and the conformance kit read, embedded: the event catalog and the schemas of its types, the module manifest's schema, the OpenAPI document, and the decision request's schema | Nothing of White Tower |

## Rules

### Domain packages never import transport packages

**Enforced** (`depguard`, rule `domain`). A domain package does not import `internal/api`, `internal/server`, `internal/webui`, `internal/cli`, the wire types in `pkg/`, or ConnectRPC. Its types and errors are its own, and each API maps them to its wire format and its error codes, so that the domain is tested without HTTP and both APIs share it.

Below it, `internal/platform` imports nothing above it (rule `platform`).

Between domains, imports go one way. The catalog imports the inventory, for the `inventory.Tooling` that it implements and the `inventory.UnusedTool` that it returns; the inventory never imports the catalog, and reaches it only through the interfaces that `cmd/whitetower/main.go` wires. The catalog reads ownership and separation of duties through an interface of its own, `catalog.Agents`, which `*inventory.Inventory` satisfies. The identity domain, `agentid`, and the inventory import neither each other: `agentid.Retirement` implements `inventory.Credentials`, which revokes a retiring agent's credentials, and `agentid.Credentials` reads ownership through `agentid.Agents`, which `*inventory.Inventory` satisfies. The module registry, `modules`, imports neither of them: `agentid.Retirement` also implements `modules.Credentials`, which revokes a revoked module's credentials in the revocation's transaction, and the registry reads the event catalog's emitters through the one `*audit.Catalog` that `main` loads. The governance state, `govstate`, imports no other domain: `agentid` reads an agent's attributes in it through `govstate.Attributes`, which the inventory writes.

### State changes run inside InTx, with their audit event

**Enforced in part** (`forbidigo`). A change of state runs in `db.InTx`, through the `Tx` it hands over:

- The change and its audit event commit together (AUD-01): `audit.Writer.Record` writes the event in the change's transaction, and its error, which the caller returns, rolls the change back.
- Notifications to the other replicas go in the transaction too: `notify.Bus.Publish` takes the `Tx`, once per transaction, never per row.
  - The changes of the governance state are the exception. Their writers take their version through `StateVersions.Next`, whose first call in a transaction registers the notification in an `AfterCommit` hook, and `notify.Bus.PublishCommitted` sends it in a statement of its own. A transaction that notifies takes PostgreSQL's notification lock as it commits, and fails when the queue of notifications is full: a halt must neither wait for that lock while it holds the version counter nor fail for a notification, which only asks the hubs to read sooner ([the design of the halt path](../plans/phase-1/P1-08-kill-switch.md#progress-notes), section 3).
  - The changes of the token signing keys are another exception. The rotation job and `whitetower keys withdraw` send their notification, on the channel `agentid.KeysChannel`, with `notify.Bus.PublishCommitted` once the change is committed, and wait for it a second at most. A withdrawal of a compromised key must never fail, nor roll back, because the queue of notifications is full, and the notification only asks the replicas to read the keys sooner: each reads them again every 10 seconds anyway.
  - The revocations of machine credentials are a third. `agentid.Credentials` and `agentid.Retirement`, for T14 and for a module's revocation, send their notification, on the channel `agentid.CredentialsChannel`, with `notify.Bus.PublishCommitted` in an `AfterCommit` hook, and wait for it a second at most. T14 revokes in a transaction that holds the version counter, which must never wait for the notification lock, and the notification only asks the replicas to read the recent revocations sooner, whose live tokens their verifiers refuse: each reads them again every 10 seconds anyway.
- Work outside the database that the change triggers runs in an `AfterCommit` hook, which only runs once the change is committed.
- Queries generated by `sqlc` that change state run on the `Tx`. Reads outside a transaction use `DB.Query` and `DB.QueryRow`.

Outside `internal/platform`, `DB.Exec` is refused, and only `internal/platform/db` opens connections. That the audit event is there, P1-02's tests check.

### Dependencies are wired in cmd/whitetower/main.go

**Enforced** (`depguard`, rule `wiring`, and `forbidigo`). `serve` makes every dependency and passes it to what uses it: no dependency injection framework, and no global state. No package registers with Prometheus's default registry, sets slog's default logger, serves through `http.DefaultServeMux` or sets OpenTelemetry's global providers. The one exception is `otel.SetErrorHandler` in `main`, the only way OpenTelemetry reports its own errors.

Package-level values that never change are fine: constants, lookup tables, compiled regular expressions, sentinel errors.

### The audit log's verifier shares no code with the core

**Enforced** (`depguard`, rule `verifier`). `pkg/auditverify` imports nothing of White Tower: it implements the formats the core writes (RFC 6962 trees, C2SP checkpoints) on its own, from their standards, so that a fault in the core is not repeated in what checks it, and auditors can trust it apart from White Tower. The core's side is `audit.Log`, which reads the log for it; `test/tamper` checks the two against each other. A domain package does not import `pkg/`, so the two meet only in tests, the APIs and the CLI.

### The core reuses the kit's reference implementations

For review. Where the core needs what the conformance kit implements as its reference, such as the canonical JSON of section 4.10 or the redaction of EP-14, the code moves from `test/conformance` to a package under `internal/` that both import, rather than being written twice: `internal/platform/canonical` and `internal/tooling` (plan P1-16, pull request 3; the maintainer's decision of 2026-12-02), then the manifest reader, in `internal/platform/manifest`, and the bundle verifier's reader of I-JSON, `canonical.ReadIJSON` (plan P1-07.1, pull request 3). The vectors keep checking it, in Go and in Python, so the core computes exactly what enforcement points compute. Plan P1-06 follows this rule for the bundle verifier and the generator of usage rules. The audit log's verifier is the exception above, since it must not share the core's faults.

### Test helpers stay out of the server

**Enforced** (`depguard`, rule `test-helpers`). `resttest` authenticates whoever a request header names, and `dbtest` starts containers: only test files import the helpers of the next section.

### Conventions

- `context.Context` comes first. A request's IDs and its principal travel in it: `logging.WithRequest`, `logging.SetPrincipal`.
- Time comes from a `clock.Clock`, so that tests control it.
- Logs are slog JSON. What a client or a remote party chooses passes through `logging.Sanitize` once, where it enters. Secrets are `logging.Secret`, and headers are logged through `logging.Header`, which redacts credentials.
- Errors that reach a caller name nothing internal: the public API answers with the problem codes of the [errors reference](../reference/api-errors.md), the module API with ConnectRPC codes, and the cause goes to the log.
- Secrets are read from files only, named by settings ending in `_file`.
- Every setting has a field comment, from which the [configuration reference](../reference/configuration.md) is generated.
- SQL is written by hand, and `sqlc` generates its Go code. Migrations only move forward.
- Metrics start with `whitetower_`, and their labels never take a value that a client chooses.

## Writing tests

The test harness (plan P1-01, step 10):

| Helper | What it gives |
| --- | --- |
| `internal/platform/db/dbtest` | PostgreSQL in Docker: one container per test binary, and for each test a migrated database with the roles of a deployment. `OpenReplica` opens a pool as another replica would, `Terminate` ends sessions as a failure would, `Superuser` checks what the roles cannot see, `EnsureAuditPartitions` creates the audit partitions of the month that a fake clock needs. Without Docker the tests skip, except in CI, where they fail |
| `internal/api/rest/resttest` | The public API, served for the test, and its generated client; `As` makes a call as a principal |
| `internal/platform/clock/clocktest` | A clock whose time moves only when the test moves it |
| `internal/platform/golden` | Comparison with files in `testdata`, which `-update` rewrites |
| `test/e2e` | The smoke test of a running deployment; CI runs it against the Compose stack |
| `test/tamper` | The tamper suite of the audit log: a database administrator changes the sealed log, and `pkg/auditverify` finds it (ST-06 to ST-08) |

A domain package's integration test takes a few lines, for example for the agents of plan P1-04:

```go
func TestProposeAnAgent(t *testing.T) {
	pool := dbtest.New(t).Open(t)
	inv := inventory.New(inventory.Options{
		DB: pool, Clock: clk, Writer: writer, Authorizer: authz.NewAuthorizer(),
		Versions: govstate.NewVersions(notify.NewMemory(), logger), Policies: inventory.NoAgentPolicies{},
		SelectorHalts: inventory.NoSelectorHalts{}, Tooling: catalog.NewUsage(catalog.UsageOptions{DB: pool, Clock: clk, Logger: logger}),
		HaltCoverage: inventory.NoHaltCoverage{},
	})
	api := resttest.New(t, rest.Options{Inventory: inv})
	resp, err := api.Client.ProposeAgentWithResponse(context.Background(), agent, resttest.As(owner))
	if err != nil || resp.StatusCode() != http.StatusCreated {
		t.Fatalf("%v %s", err, resp.Body)
	}
	golden.AssertJSON(t, "testdata/agent.json", resp.JSON201)
}
```

A test that implements an entry of the [security test catalog](../security/security-tests.md) names it in its comment: `// Security test ST-05: ...`. `test/security` checks that every automated entry of a finished plan has such a test.
