# P1-05: Agent identity and credentials

| | |
| --- | --- |
| **Phase** | 1 Core MVP |
| **Status** | In progress (1 of 5 pull requests) |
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
| 2. Signing keys and discovery | 1, 2: ES256 token keys from files on every replica, their public halves and rotation state in `signing_keys`, and the leader job that promotes and retires them; the JWKS on both listeners, from memory; RFC 8414 metadata on the machine listener; the issuer, trust domain and key settings; a development key, and the Compose and Helm wiring; the audited `whitetower keys withdraw` command, whose runbook comes with pull request 4 | Not started |
| 3. Token endpoint, gate and access tokens | 4, 5, 6; the tokens of 7; the negative tests, fuzzing and rate limits of 10; ST-25 to ST-30: `/oauth2/token` with its checks before the database, the replay cache and its job, the gate, RFC 9068 tokens, the module API's verifier in place of `NoTokens`, and the events of issuance and refusal; go-jose v4 becomes a direct dependency | Not started |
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
