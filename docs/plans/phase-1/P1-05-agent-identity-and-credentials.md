# P1-05: Agent identity and credentials

| | |
| --- | --- |
| **Phase** | 1 Core MVP |
| **Status** | In progress (3 of 5 pull requests) |
| **Size** | L |
| **Depends on** | P1-04 |
| **Unblocks** | P1-07, P1-08, P1-09 |
| **Requirements** | AID-01 to AID-09, KIL-06 |
| **Decisions** | ADR-0010 |

## Goal

Every agent and module instance proves who it is with an asymmetric key, and receives short-lived tokens that White Tower issues only when governance allows it. The token endpoint becomes an enforcement point in its own right: the moment an agent is halted or suspended, it gets no new token, except for the module API, which its enforcement point still needs (DC-1 of the [threat model](../../security/threat-model.md)).

## Scope

**In:** signing keys and rotation, discovery endpoints, credential management, the token endpoint with `private_key_jwt`, the governance gate at issuance, module identities, Kubernetes workload identity federation, client helpers, security tests.

**Out:** token exchange for per-task tokens (designed here, built in Phase 2), SPIRE integration (Could), consumption of tokens by gateways (Phase 2).

## Deliverables

- `internal/agentid` and `internal/platform/keys`.
- `/oauth2/token`, `/.well-known/jwks.json` and `/.well-known/oauth-authorization-server` on the machine listener; JWKS also on the console listener, for verifiers.
- OpenAPI operations for credentials.
- Go client helper in `pkg/` and shared test vectors for the Python helper of P1-09.
- Key rotation runbook.

## Steps

### 1. Key management

A `keys` interface (sign, public JWK, key ID, rotation state) with a file backend, shared by the three signing keys of the architecture document. Only the token key (ES256) is used here; P1-06 and P1-02 use the others. Rotation publishes the next key in the JWKS before using it, with an overlap longer than the maximum token lifetime plus clock skew.

**Done when:** a rotation under load produces no verification failure (test with clients refreshing continuously).

### 2. Discovery

- RFC 8414 metadata: issuer, token endpoint, JWKS URI, grant types (`client_credentials`), client authentication methods (`private_key_jwt`) and their signing algorithms.
- The JWKS.

**Done when:** a standard OAuth client library configures itself from the metadata.

### 3. Credential management

- Register a public key (JWK or PEM; ES256 and EdDSA accepted), with an environment label (production or non-production) and an optional expiry.
- List, revoke and rotate keys; each is identified by its RFC 7638 JWK thumbprint.
- The client ID is the agent ID.
- Allowed to the agent's owner and to operators (permission matrix). Every change is audited.
- Retiring an agent (T14) revokes every credential it has, in the transaction of the transition, through a hook that this plan adds to P1-04's lifecycle engine (P1-04's progress notes, 2026-11-12). The gate refuses a retired agent's tokens anyway (step 5); revoking them as well leaves a retired agent no live credential, should a later change of the gate let one through, and records the end of each credential in the audit log.

**Done when:** the permission and validation tests pass, and private keys are never accepted by mistake (a PEM private key is rejected with a clear error).

### 4. Token endpoint

`POST /oauth2/token`, form-encoded, with `grant_type=client_credentials` and a `client_assertion` of type JWT bearer. The assertion must meet all of these:

- signed by a registered, active key, found by `kid`;
- `iss` and `sub` equal to the client ID;
- `aud` equal to the issuer identifier alone, as a single string, and never the token endpoint's URL, as draft-ietf-oauth-rfc7523bis and FAPI 2.0 require (contracts, section 4.2);
- expiry no more than 5 minutes away;
- `iat` and `nbf` within ±60 seconds of clock skew;
- a `jti` never seen before (a replay cache in the database, cleaned by a job).

The requested `resource` (RFC 8707) must be a configured audience, such as the module API, whose identifier is the issuer identifier followed by `/module-api` (contracts, section 4.2); it becomes the token's `aud`. The response always carries `expires_in`.

**Done when:** the positive path works and every negative case of step 10 is rejected.

### 5. Governance gate

The gate runs in the same transaction as issuance, or on a consistent read. It denies when:

- the agent is retired or suspended;
- its run state is halted (agent or fleet halt);
- a production credential is used by an agent that is not `active`;
- a non-production credential is used by an agent that is not `validated`, `ready` or `active`;
- the credential is revoked or expired.

**One exception keeps the halt path whole:** a token for the module API is still issued to a suspended or halted agent, whose enforcement point needs it to acknowledge the halt, deliver its evidence and learn of the release (AID-04; [threat model](../../security/threat-model.md), DC-1). It is refused for a retired agent, and for a revoked or expired credential. Decide here whether a retired agent's enforcement point gets a short period to deliver its remaining evidence. The same decision covers the evidence about an agent recently unbound from a module: the ingestion of P1-02 accepts it within that period, if there is one (P0-03's progress notes, 2026-10-22). An enforcement point of an agent that is not `active` keeps its gate closed when it registers as `production` (contracts, section 5.4), so the exception never lets such an agent act in production.

The caller gets a generic OAuth error; the detailed reason goes to the audit log.

**Done when:** halting an agent makes its next token request for any audience but the module API fail within the same second, while its enforcement point still gets module API tokens (tests).

### 6. Access tokens

JWTs following RFC 9068:

- header: `typ: at+jwt` and `kid`;
- standard claims: `iss`, `sub` (the SPIFFE-format ID), `aud`, `client_id`, `exp` (5 minutes by default, 15 at most), `iat`, `jti`;
- White Tower claims: `wt_agent_id`, `wt_env`, `wt_risk_tier`, `wt_owner` (pseudonymous ID) and `wt_state_version`, the governance state version at issuance, useful to gateways later.

Every issuance is an audit event. The volume (about 3 per second for 1,000 agents refreshing every 5 minutes) fits NFR-07.

**Done when:** tokens verify with a standard JWT library and the published JWKS.

### 7. Module identities

Standalone module instances use the same endpoint with their own identity (`spiffe://<trust-domain>/module/<module-id>`) and credentials, created when an operator approves the module (P1-07). Their client ID is the module ID, the UUID in that SPIFFE ID, never the ID of one of its credentials (contracts, section 4.2). An enforcement point embedded in an agent's process, as the Python enforcement point is (P1-09), authenticates **as the agent** and may only serve that agent. Document both cases for P0-03 and P1-07.

The credentials of a module whose manifest declares the `enforcement-point` capability carry an environment, `production` or `non_production`, checked when they are created: the core gives it to the module's instances at registration, for the subject of their decisions ([P1-08's design note](P1-08-kill-switch.md#progress-notes), section 13, decision 7).

**Done when:** both kinds of identity obtain tokens, the claims tell them apart, and an enforcement point's module credential cannot be created without an environment.

### 8. Kubernetes workload identity federation (Should)

- Trust configuration per cluster: the issuer URL, or a static JWKS for air-gapped clusters.
- Mapping rules from namespace and service account to agent ID.
- A projected service account token, with the issuer identifier as audience, as for a key's assertion, is accepted as the client assertion. It goes through the same governance gate.
- The contracts leave workload identity out of `v1alpha1` until this step profiles it (contracts, section 4.2): the profile goes into the contracts, through an RFC, before an instance relies on it.

**Done when:** an agent in a kind cluster gets tokens without any static key (end-to-end test).

### 9. Design note: per-task tokens (Could; built in Phase 2)

Describe how token exchange (RFC 8693) will issue per-task tokens that carry the user the task is for, the chain of agents that asked for it in nested `act` claims, and a narrowed scope, for multi-agent systems (requirements Q11, the maintainer's decision of 2026-12-04). RFC 8693 lets only the current actor count for access control, so the note says how earlier agents become something a policy can trust. Reserve the claim names. Link the IETF WIMSE "AI Identity Management System" draft and the OAuth identity chaining work.

**Done when:** the note is in `docs/architecture/` and reviewed.

### 10. Client helpers and security tests

- A Go helper that signs assertions and caches tokens, refreshing them early, plus shared test vectors for the Python helper of P1-09.
- Negative tests:
  - `alg: none` and HS256 with the public key used as the HMAC secret (algorithm confusion);
  - `kid` injection, wrong audience;
  - expired and long-lived assertions, `jti` replay, clock skew;
  - a revoked key;
  - halted, suspended and retired agents;
  - a non-production key used by an agent that is not yet validated.
- Fuzzing of assertion parsing.
- Rate limits per client and per IP.

**Done when:** all run in CI, with a nightly long fuzzing run.

## Acceptance criteria

- Tokens are issued only when the gate allows it; after a halt, the next request fails immediately.
- All negative tests pass, and fuzzing runs in CI.
- JWKS rotation causes no verification failure for clients that refresh.
- At MVP load (1,000 agents refreshing every 4 minutes), the token endpoint answers with p95 ≤ 100 ms.
- The security tests assigned to this plan in the [security test catalog](../../security/security-tests.md#p1-05-agent-identity-and-credentials) pass: ST-25 to ST-30.

## Risks and open questions

| Risk or question | Mitigation or owner |
| --- | --- |
| White Tower now owns security-critical OAuth code | Narrow feature set, `go-jose`, negative tests and fuzzing, external review in P1-13 |
| Clock skew between agents and the core | ±60 s tolerance, NTP assumed (ASM-04), clear error in the audit log |
| Tokens outlive a halt by up to 5 minutes | Halts are enforced through the watch stream, not token expiry (ADR-0005) |

## Notes for implementers

- Use `go-jose` v4 with an explicit allow-list of algorithms on every parse.
- Never log assertions or tokens; log their `jti` and thumbprints instead.
- Keep the `jti` replay cache in PostgreSQL with a unique index and an expiry column; it is small because assertions live 5 minutes at most.

## Progress notes

The plan lands in five pull requests (the maintainer's decision of 2026-12-03), each from `main` once the one before is merged. The first brings the credentials, which P1-07.1's module registration waits for (its pull request 3); the token path lands whole in the third, so that the token endpoint never exists without its gate, its replay cache and its rate limits. The fifth, workload identity, a Should, waits for the RFC that profiles it in the contracts (step 8), which the maintainer asks for.

| Pull request | Steps | Status |
| --- | --- | --- |
| 1. Credentials | 3; the module credentials of 7: register, list, revoke and rotate an agent's credentials, from a JWK or a PEM public key, ES256 or EdDSA only; their two event types; T14's revocation, through the hook into P1-04's lifecycle engine; a module's credential, always with an environment, for P1-07.1 to serve; migration `00019` | Done |
| 2. Signing keys and discovery | 1, 2: ES256 token keys from files on every replica, their public halves and rotation state in `signing_keys`, and the leader job that promotes and retires them; the JWKS on both listeners, from memory; RFC 8414 metadata on the machine listener; the issuer, trust domain and key settings; a development key, and the Compose and Helm wiring; the audited `whitetower keys withdraw` command, whose runbook comes with pull request 4 | Done |
| 3. Token endpoint, gate and access tokens | 4, 5, 6; the tokens of 7; the negative tests, fuzzing and rate limits of 10; ST-25 to ST-30: `/oauth2/token` with its checks before the database, the replay cache and its job, the gate, RFC 9068 tokens, the module API's verifier in place of `NoTokens`, and the events of issuance and refusal; go-jose v4 becomes a direct dependency | Done |
| 4. Client helper, design note and runbook | 9; the helper and vectors of 10; the acceptance tests: the Go helper in `pkg/`, P1-09's vectors in its `testdata`, the design note on per-task tokens, the key rotation runbook with emergency withdrawal, the rotation under load and the p95 load test | Not started |
| 5. Workload identity (Should) | 8, after an RFC that the maintainer asks for | Not started |

### 2026-12-03: the split and the decisions of the review

The agent of pull request 1 read the plan and proposed its split and the decisions that no plan settled, before writing code. The maintainer chose the split above; the review decided the rest, the halt path's decisions included, on 2026-12-03. They bind the later pull requests too.

| Question | Decided by | Decision |
| --- | --- | --- |
| The split | The maintainer | The five pull requests of the table |
| Where the token key's private half lives, and the rotation state across replicas | The review | Key files on every replica, as a mounted Secret; their public halves and status (`next`, `active`, `retired`) in `signing_keys`, with times from `clock.Clock`, and a leader-elected job that promotes the newest `next` key once it has been published for longer than the JWKS's cache lifetime plus clock skew, and retires the old one, which stays in the JWKS for the longest token lifetime plus skew. A replica that lacks the active key's private half answers 503 and alerts, and keeps its readiness: failing every replica would also take down the console that halts. Emergency withdrawal is an audited `whitetower keys withdraw <kid>` command, which needs access to the deployment. The checkpoint key's flow stays as P1-02 built it. No private key enters the database |
| Multi-agent systems | The maintainer, 2026-12-04 | Phase 2's delegated tokens carry the chain of agents as well as the user (AID-08, requirements Q11). Pull request 3's access tokens use RFC 8693's `act` claim for nothing else, and every verifier of White Tower refuses a token that carries one until Phase 2 defines it. Step 9's design note covers the chain |
| Where the emergency withdrawal lands | The review | In pull request 2, with the keys and the rotation state it changes, so that no key is published without a way to withdraw it. Its runbook comes with pull request 4 |
| How the gate reads the governance state (halt path) | The review | One plain `SELECT`, with no locking clause, at read committed, inside the issuance transaction: the credential, the agent's governance state, its `suspended_from`, the fleet's state and the head's committed version (`wt_state_version`), in one snapshot. It takes no row lock and waits for no lock of the head, so a halt committed before it refuses the next token on every replica at once; the milliseconds of a request under way are the window that decision 5 of the [design note](P1-08-kill-switch.md#progress-notes) accepted. `last_used_at` is written after commit, with `SKIP LOCKED`, at most once an hour per credential. A per-replica cap on the token endpoint's concurrent use of the database, well below the pool, covers the read before authentication and the transaction; excess answers 503 with `Retry-After`, so token traffic never takes the connections that a halt needs until P1-08 gives halts their own pool |
| DC-1: a delivery period for a retired agent's enforcement point | The review | None. The lifetime of its last token is the only window; the runbook says to halt, let the evidence drain, then retire. The review updates DC-1 in the threat model |
| What the token endpoint checks before the database, and in what order | The review | POST with a form-encoded body of at most 8 KiB; the rate limit per IP address; the form, each parameter at most once and exactly one `resource`; `grant_type` and `client_assertion_type`; a configured `resource`, else `invalid_target`; the assertion, compact, at most 4 KiB, parsed with the allow-list {ES256, EdDSA}, a `kid` of a thumbprint's form, no `jku`, `jwk`, `x5u`, `x5c` or `crit`, and never `typ: at+jwt`; `iss` and `sub` equal lowercase UUIDs. Then one indexed read of the credential, the signature with its typed public key and algorithm, the claims, and the per-client rate limit, only on the verified client. No fixed total rate before authentication: it would let a flood from many addresses deny every agent its tokens (AT-7), while the cap of the gate's decision protects the database. The risk that remains: such a flood can deny tokens, so agents fail closed, but never delays a halt. Every authentication failure is `invalid_client`, a gate refusal `unauthorized_client`, with fixed texts. The review updates T-26 in the threat model, and ST-29 |
| The replay cache | The review | The `jti` is inserted in the issuance transaction, before the gate, so it is used up whatever the gate says; `replayed_at` audits a replay once per `jti`; a leader job deletes expired rows every minute |
| Audit events of issuance | The review | One event per issuance, as step 6 says; refusals only after the signature is verified. Pull request 3 measures the size of one event in the log, with its indexes, and records the daily and six-month volume at MVP scale here |
| How T14 revokes credentials | The review | In `apply`, before `Next`, with the reason `agent_retired`, one event per credential |
| How credential writers wait for T14 (halt path) | The review | A transaction-level advisory lock per agent or module, class "WTcr", shared only by credential writers and T14's hook. A writer checks the caller without a lock, then takes it, then reads the holder's state with a plain read; it never locks the agent's row |
| The environment of module credentials | The review | Every module credential carries one, whatever its module's capabilities, and its module must be approved. No REST operation for module credentials in pull request 1: P1-07.1 adds them |
| The gate's exception for the module API | The review | No token for a draft, proposed, rejected or retired agent, nor from a revoked or expired credential. A validated or ready agent gets tokens from a non-production credential, and an active one from either. A halted agent gets them for the module API only, as its lifecycle state allows; a suspended one for the module API only, as `suspended_from` allows. A module gets them for the module API only, while approved. This denies more than the literal reading of step 5, under which any suspended or halted agent would get module API tokens |
| Service accounts | The review; the maintainer, for the requirements | A service account may revoke a credential, and never register, rotate or list one, as the maintainer's rule that service accounts only suspend has it. A stolen automation token can then deny an agent its tokens, but never register a key that impersonates it. The maintainer wrote the rule into the requirements' permission matrix on 2026-12-03 |
| Which agents take a new credential | The review | Validated, ready, active and suspended agents: those to which a token can be, or has been, issued. A suspended agent may need to rotate a lost key |
| Rotation | The review | One transaction registers the new key, with the old one's environment, and revokes the old one, linked in the audit log. Zero downtime means registering first and revoking later |
| Who lists credentials | The review | Holders of `agent.credentials.manage` for the agent: its owners and operators, never a service account |
| What the parser tells | The review | A refusal names the kind of key given, from a fixed list, and never repeats key material, a PEM block or a JWK member's value |
| P1-09's vectors | The review | They stay with the Go helper, in `pkg/.../testdata`, until an RFC moves them into the conformance vectors |

### 2026-12-03: credentials (pull request 1)

**What it builds:**

- **Migration `00019`.** The database keeps the rules of `machine_credentials` that the token endpoint will rely on: `key_id` is the RFC 7638 thumbprint, of its form; the JWK holds no private or symmetric member, and its `kty` and `crv` match `algorithm` (ES256 on P-256, EdDSA on Ed25519); every credential carries an environment, a module's too, which replaces the check that required it of agents only; `revocation_reason` is `revoked`, `rotated` or `agent_retired`, set exactly when the credential is revoked. A trigger keeps the key, the holder, the environment, the expiry and who registered it, and makes a revocation final; a credential is never deleted. `hack/db/schema_checks.sql` checks each rule (section 7).
- **The public key parser** (`internal/agentid`, `publickey.go`). It reads a JWK object or one PEM `PUBLIC KEY` block, and accepts only an ES256 key on P-256 or an EdDSA key on Ed25519. A private key in either form is refused with a message that says so, which is the step's criterion, and so are a certificate, an RSA, symmetric, X25519, Ed448 or other key, a curve other than P-256, members beyond those of the key type, an `alg`, `use`, `key_ops` or `kid` that does not fit, coordinates that are not 32 bytes in strict base64url, a point off the curve, PEM headers, text around the block and a second block. The stored JWK holds only the members that the thumbprint hashes, written by the core. `internal/platform/keys` gains the JWK and the thumbprint of a public key, which its Ed25519 signer now uses too, and which pull request 2 reuses for ES256.
- **The credentials** (`agentid.Credentials`), with their own queries:
  - `List`, `Register`, `Revoke` and `Rotate` for agents, by thumbprint, the agent's ID being the client ID;
  - `RegisterForModule` for an approved module, by a person who holds `module.manage`, for P1-07.1 to serve;
  - at most 10 active credentials per agent or module, expired ones included, so that a retirement revokes a bounded number; a key registered once, ever, to any holder; an expiry after now, kept to the millisecond as the audit log writes it.
- **The order of a writer.** Every check that can refuse the caller, without a lock: whoever may not see the agent finds none, word for word as a missing one; a service account may only revoke; then `agent.credentials.manage` through the Authorizer, as one of the agent's owners or not, so that a token's scopes and a break-glass session's limits apply. Then the holder's advisory lock, then the holder's state and the caller again, then the rows. Under the lock, every read runs on the transaction's connection, the ownership check included (`Inventory.IsOwnerIn`), so that a writer that holds a connection and the lock never asks the pool for a second one: concurrent writers that each held one would otherwise wait for each other until their deadline, and with them a halt that shares the pool (the review of 2026-12-03). No writer locks the agent's row or its governance state, nor takes the version counter: enforcement points see nothing of a credential.
- **T14's hook.** `inventory.Credentials`, which the lifecycle engine calls for `retire` beside the cancellation of the open review, once it holds the agent's row, its governance state and its use case, and before it takes its version. `agentid.Retirement` implements it: the agent's advisory lock, then every active credential revoked with `agent_retired` and the person who retires the agent, one event each. It stands apart from `Credentials`, which reads the inventory, so that `cmd/whitetower/main.go` makes it before the inventory, as P1-16's `catalog.Usage` does.
- **Two event types of the core**, `whitetower.credential.registered.v1` and `whitetower.credential.revoked.v1`, with the agent as subject when the holder is an agent, the holder in their data, keys by thumbprint and people by pseudonymous ID. A rotation's events name each other's key.
- **The public API.** `listAgentCredentials`, `registerAgentCredential`, `revokeAgentCredential` and `rotateAgentCredential`, under the tag `credentials`, replace the placeholder `manageCredentials` of `internal/authz`. The JWK's schema keeps every member, so that a private member reaches the parser rather than being dropped by the generated server.

**Tests:**

- The parser: every kind of key accepted and refused, each refusal checked to repeat none of the input; two fuzz tests, run for 40 seconds each, which check that a refusal is `Invalid` and repeats nothing of the input but the parser's own text, and that an accepted key holds no private member and reads back the same.
- The thumbprints of RFC 7517's EC key and RFC 8037's Ed25519 key, as go-jose computes them.
- The credentials on PostgreSQL: each operation by an owner, a delegate and an operator, with its event; every refused caller (another owner, the advisory committee, an auditor, a user, a break-glass session, a token without the scope, a service account but for a revocation); the lifecycle states; the bound; a key registered once; what a registration refuses before storing anything; revocation and rotation; module credentials.
- The advisory lock, on connections that wait at most 200 ms for a lock: refused callers take no lock while another session holds the agent's credential lock and rows, and the allowed ones time out; a halt of an agent goes through while a registration of that agent holds its transaction open; registrations at the bound take turns; a registration that races a retirement, in either order, is revoked by it or refused, and never left active; a retirement that waits for the credential lock holds no version; and, on a pool of two connections both held by writers waiting for the lock, two registrations and a revocation of one agent all finish.
- The inventory calls the hook once, for T14 only, before any version.
- The database's rules, in `hack/db/schema_checks.sql`, and the API, with the members of the schema and each refusal's problem.

Each test failed with its rule broken: a private member or block let through, the agent's row locked by a writer, the pre-lock check removed, the advisory lock removed from a registration or from the retirement, the hook moved after the version, the finality trigger disabled, the JWK replaced before the parser, and the ownership check read on the pool under the lock.

**Differences from the plan:**

- Step 3 allows credentials "to the agent's owner and to operators": a service account with the operator role may only revoke one (the review's decision on service accounts).
- Step 7 asks for an environment on the credentials of modules that declare the `enforcement-point` capability; every module credential carries one.
- Step 3 registers credentials for any agent; only validated, ready, active and suspended agents take a new one.
- The coverage tests of P1-04 wrote credentials that the new rules refuse; they now write valid ones.

**Follow-ups:**

- P1-07.1 pull request 3 serves `RegisterForModule` on its module operations, revokes a module's credentials when it revokes the module (MAN-4), and reads a module credential's environment at registration (MAN-5).
- Pull request 3 writes `last_used_at`, which coverage C1 reads, as the review's decision on the gate says.
- The permission matrix read "Manage agent credentials: own, operator"; the maintainer's decision of 2026-12-03 adds that a service account only revokes a credential.

### 2026-12-10: signing keys and discovery (pull request 2)

The agent proposed the design before writing code, and the review decided its questions. They bind the later pull requests too.

| Question | Decision |
| --- | --- |
| The rules of `signing_keys` | Scoped by purpose. Token keys follow the new rules, their times always from `clock.Clock`, never from the column's default; the checkpoint key's flow and the sealer's queries stay as P1-02 built them |
| Which keys are published and made active | Only keys whose private half the host holds: a replica publishes the keys of its own directory, with public halves derived from its files, and the leader's job makes active only a key that its own directory holds. Whoever can write the database alone publishes no key |
| How the replicas learn of a change | A notification once the change commits (`notify.Bus.PublishCommitted`, an exception that `docs/development/internals.md` records with its reason), a read every 10 seconds, and a JWKS served from memory with an ETag. A replica that has not read the database for 30 seconds answers 503 rather than keep publishing a key that may be withdrawn |
| The timings | `Cache-Control: max-age=300` as a constant. A next key becomes active once published for 8 minutes (2 minutes for a key added to a Secret mounted whole to reach every pod, which exceeds the 30 s after which a replica that cannot read the database stops answering, plus the cache's 300 s, plus 60 s of skew); a retired key stays published for 16 minutes 30 seconds (30 s plus the longest token lifetime, 15 minutes, plus 60 s of skew). The advisory lock class "WTky" is taken only by the job and the command |
| Withdrawing the active key | It takes an explicit choice: `--promote <kid>`, a next key that the host holds; `--no-replacement` when no key is next; otherwise a refusal that lists the next keys. Keys in one directory may leak together, so no sibling key is trusted unless the caller names it |
| The command | `whitetower keys withdraw <kid> --reason <reason>`, the reason one of `compromised`, `suspected_compromise` and `published_in_error`, for token keys only, with no REST operation; `whitetower keys list`, read-only |
| The paths | The JWKS on both listeners; the metadata on the machine listener only, which advertises the token endpoint now, answering 404 until pull request 3 |
| The key files | A directory of `*.pem` files, dot files skipped, at most 10 files of 16 KiB each, Kubernetes' `..data` links followed and no link out of the directory. Key material and file contents never reach a log or an error |
| The alert | The gauge `whitetower_token_signing_unavailable{reason}`, with the reasons `stale`, `private_key_missing` and `no_active_key`; readiness stays as it is |
| The audit events | `whitetower.signing_key.changed.v1` (published, activated, retired) and `whitetower.signing_key.withdrawn.v1` |

**What it builds:**

- **Migration `00020`.** Every signing key is named by its RFC 7638 thumbprint and holds an ES256 key on P-256 or an EdDSA key on Ed25519, with no private or symmetric member. A token key is ES256, its times agree with its status and with each other, and it moves forward only: `next` to `active`, `retired` or `withdrawn`, and so on. Its times and its withdrawal never change once set. Only a token key is withdrawn, with a reason from the fixed list. Every key keeps its key, purpose and creation, and none is deleted. `hack/db/schema_checks.sql` checks each rule (section 8).
- **ES256 in `internal/platform/keys`.** `ES256` implements `Signer`, with the JWK and the thumbprint that pull request 1 added; `ReadDir` reads a key directory as the decision says, and returns one error per file it skips, which names the file and never its content.
- **The rotation** (`agentid.TokenKeys`). The leader job `token-keys`, every 10 seconds, publishes each key of its directory that the database does not know, as `next`, and makes the newest `next` key that it holds active: at once when no key is active, otherwise once published for the delay. It retires the key it replaces, and the other `next` keys that are not newer than the new one, which it supersedes: those published in the same turn too, which share its creation, or a later turn would promote one of them in its place. `Withdraw` takes a key out of service for good, and `List` reads every token key. Both writers take the "WTky" lock, write every time from the clock, never earlier than a time already recorded, so that a replica whose clock is behind keeps the times in order, and record each change in the audit log.
- **Each replica's keys** (`agentid.KeySet`). It reads its directory and the rotation state on start, on every notification, and every 10 seconds, and keeps in memory the JWKS of the keys it holds that are `next`, `active` or retired within the window, with its ETag. No request for the JWKS reads the database. `Signer` returns the active key, for pull request 3, or an error with the reason why the replica cannot sign.
- **The OAuth endpoints** (`internal/api/oauth`). `/.well-known/jwks.json` on both listeners, with `Cache-Control: public, max-age=300` and an ETag that answers 304, or 503 with `no-store` and `Retry-After: 10`. `/.well-known/oauth-authorization-server` on the machine listener: the issuer, the token endpoint, the JWKS URI, the grant `client_credentials` and `private_key_jwt` with ES256 and EdDSA.
- **The settings** `machine_identity.issuer`, an https origin with no path, and `machine_identity.token_key_dir`, both required to serve.
- **The commands** `whitetower keys list` and `whitetower keys withdraw`, which need the database and the key directory only. The withdrawal's event names the host where it ran. A key ID may start with a dash, as one in 64 does, so the command takes the key after `--`, and the key to promote as `--promote=<key-id>`, as its help says.
- **The metrics** `whitetower_token_signing_unavailable{reason}` and `whitetower_token_keys_published`.
- **The wiring.** A development key in `deploy/compose/dev/secrets/token-signing-keys`, mounted by both Compose stacks as a directory and read in place by `task run`; the issuer of each is the machine listener's published address. The Helm chart requires `machineIdentity.issuer` in its schema, and mounts the token key Secret whole, never by `subPath`, which the kubelet does not update.

**Tests:**

- The rotation, on PostgreSQL and a fake clock a week in the past, so that a time from PostgreSQL's clock fails: the first key is active at once; a next key replaces the active one only once published for the delay; the newest supersedes the older ones; of keys published in one turn, the greater ID becomes active and supersedes the others, and a key that a withdrawal names supersedes those published with it, so that no later turn promotes another; the promotion delay is no shorter than a replica's stale delay; only a key the leader holds becomes active; each change has its event and its notification; a replica whose clock is an hour behind keeps every time in order, whether the latest recorded is a retirement, an activation or a creation; the job rotates the keys that its replica holds, and none while the directory cannot be read.
- The withdrawal: of a next, a retired and an active key; every refusal, the listing of the next keys and the key that the host does not hold included; with no replacement, the next key added becomes active at once.
- Each replica: it publishes the keys it holds and signs with the active one, and never a withdrawn key, whose file it still holds; it keeps a retired key for the window and not a second longer; one that lacks the active key answers unavailable; with no active key it publishes and signs nothing; it stops answering 30 seconds after its last successful read of the database, and answers again once it reads; with its pool closed and its key file removed, it serves what it read last; an announced change reaches every replica at once; it reads again every 10 seconds; the metrics follow each case.
- The endpoints: go-oidc configures itself from the metadata, fetches the JWKS and verifies a token signed by the active key, and refuses one signed by a key outside the set; the JWKS's caching, its ETag and 304; a 503 that no cache keeps and that names no reason. The listeners serve each path where the decision says, and the token path answers 404.
- The commands: the server publishes its key and makes it active with no one's help; `keys list` and `keys withdraw` with each refusal and the event, the host included, for an active key whose ID starts with a dash. `TestSecretsNeverLeak` puts canaries in a token key and in a file that is not a key, and finds none in the logs, the answers, the JWKS, the metadata or the output of `keys list`.
- The configuration's refusals of an issuer; the packaging of each stack, of `task run` and of the chart, whose key directory the core reads.

Each test failed with its rule broken: each of the three times that a clock behind must follow, a key promoted that the leader does not hold, no replacement accepted beside next keys, a promotion from another host, the promotion delay, a propagation shorter than the stale delay, the supersession, that of keys published together, a time from another clock than the injected one, the job given no keys, the staleness, the missing private half, the notification, the timer, the retired window, the ETag, the 503's caching, the metadata's issuer, an issuer with a path, a key file's content in an error, the finality of a withdrawal, and the chart's and a stack's key directory.

**Differences from the plan:**

- The table's row named a trust domain setting: it moves to pull request 3, which uses it in the tokens' claims (the review's decision 8).
- The proposal derived the delays from the 10-second read. The promotion delay takes instead the 2 minutes that a key added to a Secret mounted whole may take to reach every pod, which exceed the 30 seconds that a replica that cannot read the database keeps answering for its keys: 8 minutes (the review's decision below). The retired window takes the 30 seconds: 16 minutes 30 seconds, since a late Secret never makes a replica sign with a retired key, while a late read of the database does.
- Step 1 names a keys interface with a rotation state. The interface, `keys.Signer`, stays without one: the rotation state is in `signing_keys`, which `agentid` reads, since the checkpoint key's flow keeps its own.

**Follow-ups:**

- Pull request 3: the token endpoint signs with `KeySet.Signer`, its first caller outside tests, and the module API's verifier refuses tokens while the replica's key set is stale.
- P1-06 reuses the key set for the bundle keys by making its purpose a parameter, as `signing_keys` already keeps keys by purpose.
- Pull request 4: the runbook of the rotation and of the emergency withdrawal.
- A verifier outside the core should fetch the JWKS again when it meets an unknown `kid`, at most once every few seconds, as go-oidc does. That is for the plan that writes the reference enforcement point's verifier, or for a contract change through an RFC.

**The review's decision on Secret propagation (2026-12-10).** A key added to a Kubernetes Secret mounted whole reaches the pods within about two minutes, the kubelet's sync period plus its cache, so a replica may publish a new key later than the leader. The promotion delay grows to cover it: `secretPropagation` (2 minutes) plus the cache's 300 s plus 60 s of skew, 8 minutes, and a test holds that `secretPropagation` is no shorter than `staleAfter`, so it covers a replica's late read of the database too. The retired window stays at 16 minutes 30 seconds.

### 2026-12-10: the credentials of a revoked module (P1-07.1 pull request 3)

P1-07.1's third pull request serves the module credentials of step 7 and revokes them with their module (MAN-4). The review decided how, on 2026-12-10 (P1-07.1's decision 8); it binds the credential writers that come later too.

| Question | Decision |
| --- | --- |
| The order of a module's revocation | Every check that can refuse the caller, without a lock; the module's row, `FOR NO KEY UPDATE`; then the module's "WTcr" lock, through `agentid.Retirement.RevokeModule`; the module's state again; every active credential revoked, one event each; the approved manifests retired and the pending ones declined; the module revoked; its event. A credential writer takes "WTcr", then reads the module with a plain read, and never locks its row: the foreign key of its insert takes `KEY SHARE` of the module's row, which `FOR NO KEY UPDATE` lets through, so the two never wait for each other in a cycle. A registration that commits first is revoked by the revocation; one that waits for the lock finds the module revoked, and is refused |
| The revocation's reason | A new reason, `module_revoked`, an additive value of the enum of `whitetower.credential.revoked.v1`. Migration `00021` replaces `00019`'s check of `revocation_reason`, and allows the new reason only for a module's credential |

The module credentials' operations follow pull request 1's decisions: `ListForModule`, `RevokeForModule` and `RotateForModule` beside `RegisterForModule`, for whoever holds `module.manage`; a service account may only revoke one. A revocation works whatever the module's status; a registration and a rotation need an approved module whose manifests declare `identity: module`, since the instances of a module that declares `identity: agent` authenticate as the agent they run inside.

### 2026-12-10: token endpoint, gate and access tokens (pull request 3)

The agent proposed the design before writing code, and the review decided its questions. They bind pull request 4 too.

| Question | Decision |
| --- | --- |
| 1. The trust domain | `machine_identity.trust_domain`, required to serve, checked as a SPIFFE trust domain. The Helm chart requires it in its schema |
| 2. The token lifetime | `machine_identity.token_lifetime`: 5 minutes by default, from 1 to 15 minutes |
| 3. The resources | The module API is the only audience. Other resources are an option of `agentid.Tokens` that only tests set |
| 4. A revoked credential's live tokens | They die with their credential. A token names its credential's thumbprint in `wt_credential`, and the verifier refuses a token without one. Each replica keeps in memory the credentials revoked within the longest token lifetime plus the clock skew. It reads them on start, on a notification and every 10 seconds, stops answering after 30 seconds without a read, and compares `revoked_at` with its own clock, never with `now()`. A revocation, a rotation and T14 notify once they commit, through an `AfterCommit` hook and `PublishCommitted` |
| 5. The module API while the replica cannot answer for its keys | UNAVAILABLE whenever the JWKS would answer 503 |
| 6. The JOSE header | An allow-list before go-jose: `alg`, `kid` and `typ`, each once and each a string. The verifier applies the same rule, with `typ: at+jwt` |
| 7. Claims and parameters | `iss`, `sub`, `aud`, `exp`, `iat` and `jti` are required, and `nbf` is checked when present. Refused: a claim given twice, `act` and `may_act`, a parameter given twice, and a non-empty `scope`, with `invalid_scope`. `client_id` is accepted when it equals `iss`. Any other unknown parameter is ignored |
| 8. Where the per-client limit sits | Right after the signature, before the claims |
| 9. The rate limits | Per address, 50 per second with a burst of 1,000; per client, 5 per second with a burst of 500. Settings, with bounds. The eviction of `ratelimit` is reused |
| 10. The cap on the database | `max(1, database.max_connections / 4)` slots per replica, a wait of 100 ms at most, then 503 with `Retry-After: 1` |
| 11. The event types | `whitetower.access_token.issued.v1` and `whitetower.access_token.refused.v1` |
| 12. The pull request | One, committed by area |

**What it builds:**

- **Migration `00022`.** The replay cache, `used_assertions`, gains `replayed_at`, so that a replay is audited once per `jti`, and checks of its client ID, a lowercase UUID, and of its `jti`, printable ASCII of at most 255 characters. A partial index on `machine_credentials.revoked_at` serves each replica's read of the recent revocations. `hack/db/schema_checks.sql` checks the new rules.
- **The client assertions** (`internal/agentid`, `jws.go` and `assertion.go`). `ParseAssertion` runs before the database: at most 4 KiB in compact form; the protected header read by the core's own scan, which refuses a member given twice and any member but `alg`, `kid` and `typ`, each a string; `alg` ES256 or EdDSA, `kid` of a thumbprint's form, and `typ` absent, `JWT` or `client-authentication+jwt`, never `at+jwt`; then go-jose's parse, with the same algorithms; and `iss` and `sub` equal, a lowercase UUID. `Tokens.Authenticate` reads the credential by client and `kid`, with one indexed read, and verifies the signature with its typed public key, in the algorithm that the credential fixes. The claims follow decision 7: an expiry at most 5 minutes after `iat` and ahead of the core's clock, and an `iat` or `nbf` at most 60 seconds ahead.
- **The issuance** (`agentid.Tokens`), in one transaction at read committed:
  1. the `jti`, inserted per client, so that it is used up whatever the gate then decides; a replay is refused, and recorded once;
  2. the gate, one plain read (`GateState`) of the credential, its holder's governance state, the fleet's and the governance head's committed version, which waits for no lock, as the review's decisions of 2026-12-03 say;
  3. the token, signed with the replica's active key, and its event.

  A refusal of a client whose signature verified is an event with its reason, which commits with the used `jti`. After commit, `last_used_at` is written at most once an hour per credential, with `SKIP LOCKED`, at the application's time. The leader job `used-assertions-cleanup` deletes, every minute, the used assertions that expired more than the skew ago, at most 10,000 per transaction.
- **The access tokens** follow RFC 9068: `typ: at+jwt` and `kid`; `iss`, `sub` (`spiffe://<trust domain>/agent/<agent ID>` or `.../module/<module ID>`), `aud`, `client_id`, `exp`, `iat` and `jti`; for an agent, `wt_agent_id`, `wt_env`, `wt_risk_tier`, `wt_owner` and `wt_state_version`; for a module, `wt_env` and `wt_state_version`; and for both, `wt_credential`. A token never outlives its credential's expiry.
- **The verifier** (`agentid.Verifier`) checks a token from the key set's memory: the header's allow-list with `typ: at+jwt`, ES256 with a key of the replica's JWKS, the issuer, the module API as audience, a lifetime of at most 15 minutes, a subject of the trust domain that `client_id` and `wt_agent_id` match, an environment, a state version, a `jti` of the core's form, and a credential that is not revoked. It answers for nothing while the JWKS would answer 503.
- **The key set** (`agentid.KeySet`) also keeps the verifying keys, and the credentials revoked within 16 minutes, the longest lifetime plus the skew, read with the keys. `agentid.Credentials` and `agentid.Retirement` announce a revocation on `agentid.CredentialsChannel` once it commits, and the key set subscribes to it. That covers an agent credential's revocation and rotation, T14, and, since P1-07.1 pull request 3 merged first, a module credential's revocation and rotation and the revocation of the module (`Retirement.RevokeModule`).
- **The token endpoint** (`internal/api/oauth`, `token.go`), at `POST /oauth2/token` on the machine listener. It checks each request in the order of the review's decision, the cheap checks first: the size, at most 8 KiB, and the limit per address; whether the replica can sign, from memory; the form, each parameter once, a parameter without a value counted as omitted (RFC 6749, section 3.2), the grant type, the assertion type, no scope and one resource that the core serves; the assertion's form; a slot of the endpoint's share of the pool; the credential and the signature, then the limit per client; then the issuance. Every refusal is an OAuth error in the core's own words, with status 400 (413 over the size, 429 or 503 with `Retry-After`), and no response is cached.
- **The module API** authenticates calls with `moduleapi.Tokens`, which replaces `NoTokens`: one Authorization header with a Bearer token, the caller as its token describes it, and UNAVAILABLE while the verifier cannot answer (P1-07.1's progress notes of 2026-12-10).
- **Two event types of the core.** `whitetower.access_token.issued.v1` names the client, the credential by thumbprint, the resource, the environment, the token's ID and expiry and the state version. `whitetower.access_token.refused.v1` names the client, the credential, the resource and a reason from a fixed list. An agent's events have the agent as subject.
- **The settings** `machine_identity.trust_domain`, `token_lifetime`, `token_rate_limit`, `token_rate_burst`, `token_client_rate_limit` and `token_client_rate_burst`, and **the metrics** `whitetower_access_tokens_issued_total{holder}` and `whitetower_token_requests_refused_total{reason}`, whose reasons form a fixed list.
- **The eviction of `ratelimit`** drops a bucket only once it has refilled: after its refill time, burst / rate, without a request, and a minute at least. It dropped every bucket idle for a minute, which gave a client of the token endpoint, whose bucket refills in 100 seconds with the defaults, a whole new burst after a pause of a minute (the review of 2026-12-11). `MaxKeys` and the overflow bucket bound the memory as before: the limit per address refills within 20 seconds with its defaults, and the limit per client has one key per authenticated client.
- **The wiring.** `cmd/whitetower/main.go` makes the issuance, the endpoint and the verifier, subscribes the key set to the revocations, and runs the cleanup job. Both Compose stacks and `task run` use the trust domain `whitetower.localhost`; the Helm chart requires `machineIdentity.trustDomain`. go-jose v4 becomes a direct dependency, as the plan's notes for implementers ask.

**The event volume.** Measured on PostgreSQL 17, the image of the tests, over 5,000 issuances: one `whitetower.access_token.issued.v1` event takes 1,076 bytes in `audit_events` with its four indexes (567 bytes of canonical JSON, in a row of 803 bytes), and 504 bytes of leaf and tree hashes once sealed, about 1.6 KB in all. At MVP scale, 1,000 agents that refresh every 4 minutes, that is 4.2 events a second, 2% of NFR-07's 200 a second, and 360,000 a day: about 570 MB a day, 390 MB of events and 180 MB of leaves and hashes. Over the 180 days that `audit.retention.days` keeps by default, 65 million events take about 70 GB; their leaves and hashes, which retention keeps so that the log still verifies, add about 33 GB every six months. Refusals add to this only for clients whose signature verified, within their own rate.

**Tests:**

- The assertions, without a database: the header's allow-list, member by member, each refusal in the core's own words; the issuer and the subject; every claim of decision 7, at its bound and past it. Two fuzz tests, `FuzzParseAssertion` and `FuzzVerify`, run for 60 seconds each: whatever the input, a refusal is the core's own error and repeats nothing of it.
- The verifier, on a key set in memory: it takes the tokens that the core issues, for an agent and a module, and refuses every other form (algorithm, header, issuer, audience, times, subject, trust domain, client ID, environment, state version, `jti`, a missing or revoked credential, `act`); it answers for nothing while stale or without the active key's private half.
- The issuance, on PostgreSQL and a fake clock: tokens for agents and modules, with their claims and events; only the resources configured; the gate's table of lifecycle states, environments, halts, suspensions, the fleet's halt and the module's approval; revoked and expired credentials, and a token capped by its credential's expiry; a replay refused and recorded once; an assertion used up whatever the gate decides; each refused claim recorded with its reason; the signature with the client's registered key and algorithm, and algorithm confusion; a halt committed before the request refuses it, and the gate waits for no lock that a halt holds; the last use, hourly, never waiting for a locked row, at the application's time, and once an hour still when two replicas read the credential before either records it; the cleanup, in batches, keeping the skew; no token while the replica cannot sign; a revoked credential's live tokens refused on every replica, to the last second of a 15-minute token; a revocation announced once it commits, and only then; a module credential's revocation and rotation, and the module's revocation, which end the live tokens of its credentials on every replica, and of no other module.
- The endpoint, over HTTP: a standard OAuth client (`golang.org/x/oauth2/clientcredentials`) gets a token, which go-oidc verifies with the JWKS; every refusal of decision 7, with its code, its fixed text and no cache, and a parameter without a value counted as omitted; the limits per address and per client, a forged request using up none of the client's bucket; while the replica cannot sign, 503 before the form is read; and a flood beyond the slots answers 503 with `Retry-After: 1` while a halt commits on the same pool.
- The module API takes one Bearer token, gives its handlers the caller, and refuses every other form; it answers UNAVAILABLE while the verifier cannot answer. The listeners route the token path to the endpoint.
- The server: it issues a token at its machine listener with the issuer and trust domain of its settings, and its module API takes it. The tests that call the module API with a token the core did not issue, and the API smoke test, first wait for the JWKS to answer, since the module API answers UNAVAILABLE until the replica has read its keys. The packaging: each stack, `task run` and the chart give the core a trust domain, and the chart's schema refuses a missing or malformed one.

Each test failed with its rule broken. After `main` was merged, 63 mutations were run again, each against the tests that guard its rule, and the code restored by a write of its text: each member of the header's allow-list, a member given twice, `typ: at+jwt`, the assertion's size, `iss` equal to `sub`, each claim's bound, `act`, each step of the gate, the module API's exception, the `jti` used up before the gate, the replay recorded once, each refused claim recorded, the hourly last use and its `SKIP LOCKED`, the gate's plain read, the cleanup's skew and batches, the algorithm that the credential fixes, the token capped by its credential's expiry, the verifier's audience, lifetime, trust domain, `typ` forms, `wt_credential` and revocations, the revoked window and its clock, the missing private half, the announcements of a revocation, of T14, of a module's revocation and after commit, the order of the endpoint's checks, the per-client limit after the signature, the slots and their wait, `Retry-After`, the parameters given once or empty, the scope, `no-store`, the `Bearer` token type, the module API's one header, the caller's expiry and UNAVAILABLE, the listener's route, the verifier's trust domain in `main`, the trust domain of the chart, the development stack and `task run`, the configuration's form of a trust domain, and the schema's form of a `jti`, its characters and its length. Three survived, and gained the cases that kill them: a revocation kept to the last second of a 15-minute token, a use recorded by another replica within the hour, and a subject without its trust domain. One survives as an equivalent mutation: a verifier that checks any SPIFFE prefix rather than its trust domain's still refuses a subject of another trust domain, whose kind it then cannot read.

**Differences from the plan:**

- Step 6's claims gain `wt_credential`, the thumbprint of the credential that obtained the token, so that a verifier refuses the live tokens of a revoked credential (decision 4). A module's tokens carry no `wt_agent_id`, `wt_risk_tier` or `wt_owner`.
- The review asked for the agent or the module as the subject of the events. The envelope's subject is an agent's ID (contracts), so a module's events have none; their `client` member names the module.
- Step 4 allows any configured audience: the module API is the only one (decision 3).
- Step 4 asks for `iat` and `nbf` within 60 seconds of skew. They may be 60 seconds ahead of the core's clock at most; an older `iat` is bounded by the expiry, at most 5 minutes after it.
- The review updates the threat model after the merge: DC-1, since a retired agent's last token now dies with its credentials, so that "halt, let the evidence drain, then retire" becomes mandatory; and T-26, for the endpoint's order and cap. This pull request leaves the threat model as it is.

**Known limits:**

- With settings whose buckets refill slowly, the buckets of idle addresses stay longer: past `ratelimit.MaxKeys` of them, new addresses share one bucket until others have refilled.
- Behind a proxy or a NAT gateway, every client shares one address, until P1-12 brings trusted proxies.
- A replica's module API answers UNAVAILABLE from its start until its first read of the keys, a moment later, as its JWKS answers 503. Readiness does not wait for that read, as pull request 2 decided for the JWKS: a replica without its keys still serves the console that issues halts.
- A flood from many addresses can deny agents their tokens, so that they fail closed, but never delays a halt: the cap leaves three quarters of the pool (the review's decision of 2026-12-03).

**Follow-ups:**

- Step 10's nightly long fuzzing run needs a CI workflow, which agents do not edit: the maintainer's.
- Pull request 4: the Go helper and P1-09's vectors, the design note on per-task tokens, the runbook of the rotation and of the emergency withdrawal, and the p95 load test.
