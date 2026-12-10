# Development services

Local services for development and evaluation, started with `task dev` (see [docs/development.md](../../../docs/development.md)). **Every credential here is for local development only**; none of them may be reused anywhere else.

| Service | Address | Credentials |
| --- | --- | --- |
| PostgreSQL | `127.0.0.1:5432`, database `whitetower` | Superuser, for administration: `whitetower` / `whitetower-dev-only`. Roles of the deployment: see below |
| Keycloak | `http://127.0.0.1:8180`, realm `whitetower` | Administration console: `admin` / `admin-dev-only` |
| Core (profile `core`) | Console and API `https://127.0.0.1:8443`; module API `https://127.0.0.1:9443`; health and metrics `http://127.0.0.1:9090` | Sign in as a [test user](#test-users) at `https://127.0.0.1:8443/auth/login`. The certificate is self-signed, made at startup |
| OpenTelemetry collector (profile `otel`) | OTLP gRPC `127.0.0.1:4317`, HTTP `127.0.0.1:4318` | none |

## Ports already in use

Each host port can be changed without editing the Compose file: create a `.env` file next to `compose.yaml` (it is ignored by Git) with the variables you need.

```sh
# deploy/compose/dev/.env
WT_POSTGRES_PORT=15432
WT_KEYCLOAK_PORT=8180
WT_CONSOLE_PORT=8443
WT_MACHINE_PORT=9443
WT_OPERATIONS_PORT=9090
WT_OTLP_GRPC_PORT=4317
WT_OTLP_HTTP_PORT=4318
```

Signing in needs `WT_CONSOLE_PORT` at 8443: the realm registers the core's callback on that port only, and Keycloak refuses another. `WT_KEYCLOAK_PORT` may change: Keycloak's hostname and the core's issuer follow it, in Compose and in `task run`.

## Database roles

[`postgres/roles.sql`](postgres/roles.sql) creates the roles of a deployment when PostgreSQL starts on an empty volume. Their passwords are in `secrets/`, mounted as files under `/run/secrets` as a Kubernetes Secret would be.

| Role | Password | Used by |
| --- | --- | --- |
| `whitetower_migrator` | `whitetower-migrator-dev-only` | `whitetower migrate`: the one-off `migrate` service of the `core` profile, and `task migrate`. It owns the schema |
| `whitetower_app` | `whitetower-app-dev-only` | The core. It belongs to `whitetower_runtime`, which may read and write data but never change the schema |

A volume created before these roles existed lacks them: `docker compose down --volumes` deletes it, with the development data, and the next start creates the roles.

## Audit checkpoint key

The core signs the checkpoints of its audit log with the Ed25519 key in `secrets/audit-checkpoint-key`, under the origin `whitetower.localhost/audit`. The key is public and for development only. A deployment makes its own, and keeps it apart from the database's backups:

```sh
openssl genpkey -algorithm ed25519 -out audit-checkpoint-key.pem
```

## Access token key

The core signs the access tokens of agents and modules with the ES256 keys of a directory, `secrets/token-signing-keys`, which holds one key for development only, public like the others. Compose mounts it at `/run/secrets/token-signing-keys`, as a Kubernetes Secret mounted whole would be, and `task run` reads it in place. The issuer of the tokens is the module API's address, `https://127.0.0.1:9443`, which follows `WT_MACHINE_PORT` in Compose, and both listeners publish the keys at `/.well-known/jwks.json`. A deployment makes its own keys, one PKCS #8 file ending in `.pem` per key, and gives every replica the same directory:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out token-key-1.pem
```

`whitetower keys list` shows the state of each key, and `whitetower keys withdraw` takes one out of service.

## Traces from the core

The core exports no trace by default. To send them to the collector, which prints what it receives, add `WT_TRACING_OTLP_ENDPOINT=http://otel-collector:4318` to `.env` and start both profiles:

```sh
docker compose --profile core --profile otel up -d --build
docker compose logs -f otel-collector
```

## Test users

Realm `whitetower` has one user per role of the [permission matrix](../../../docs/requirements/mvp-requirements.md#521-permission-matrix-initial-refined-in-plan-p1-03), each in the matching group, a user with two roles and a disabled user. The password of every user is `whitetower`.

| User | Group | Role |
| --- | --- | --- |
| `steering` | `wt-steering` | AI steering committee |
| `advisory` | `wt-advisory` | AI advisory committee |
| `owner` | `wt-owners` | Agent owner |
| `user` | `wt-users` | User |
| `operator` | `wt-operators` | Platform operator |
| `auditor` | `wt-auditors` | Auditor |
| `admin` | `wt-admins` | Platform administrator |
| `multirole` | `wt-owners`, `wt-operators` | Agent owner and platform operator |
| `inactive` | `wt-users` | None: Keycloak disables the account, so it cannot sign in |

Tokens carry the groups in a `groups` claim, which plan P1-03 maps to roles. Each user has a fixed ID, the same in the [evaluation realm](../eval/keycloak/whitetower-realm.json), which Keycloak puts in the `sub` of its tokens: a user stays the same principal when Keycloak imports the realm again.

## Signing in

The core of the `core` profile, and the one of `task run`, sign in through this Keycloak. Open `https://127.0.0.1:8443/auth/login`, and sign in as a test user. The console's **Sign out**, at `https://127.0.0.1:8443/`, signs out of the core, then Keycloak asks you to confirm that you sign out of it too: choose **Logout**, or Keycloak keeps its session and the next sign-in asks for no password. The console signs out with a POST that carries the session's CSRF token, so that no other site can sign you out: opening `/auth/logout` signs nobody out, and the placeholder page of `task run` has no **Sign out** ([development guide](../../../docs/development.md#first-run)). Use `127.0.0.1`, never `localhost`: the cookies of a sign-in belong to one host name.

- **Two addresses.** Browsers reach Keycloak at `http://127.0.0.1:8180`, the issuer of its tokens (`KC_HOSTNAME`). The core in Docker reaches it at `http://keycloak:8080`, its discovery URL (`WT_AUTH_OIDC_DISCOVERY_URL`): Keycloak's back channel follows the address of each request (`KC_HOSTNAME_BACKCHANNEL_DYNAMIC`). `task run` reaches it at the issuer, as browsers do.
- **Scopes.** The core asks for `openid`, `profile` and `email` only (`WT_AUTH_OIDC_SCOPES`). Keycloak defines no `groups` scope and refuses a request for one, while the client's own mapper already puts the groups in the ID token.
- **Start order.** The core starts without Keycloak, and keeps trying to reach it, after a delay that doubles from one second to a minute. Until it does, `/auth/login` and `/auth/callback` answer 503, while break-glass, when it is on, and the rest of the core work. The `core` profile waits for a healthy Keycloak, so that sign-in works as soon as the core is up. Run `task dev` before `task run`, or the first sign-ins wait for the next attempt.
- **State key.** The core signs the state of each sign-in, which the browser keeps in a cookie until Keycloak sends it back, with the key in `secrets/oidc-state-key` (`WT_AUTH_OIDC_STATE_KEY_FILE`). The key is public and for development only. A deployment makes its own, of at least 32 bytes in base64, and gives every replica the same file, so that a sign-in can end on another replica than the one it started on, or after a restart:

  ```sh
  openssl rand -base64 32 > oidc-state-key
  ```
- **A Keycloak from before 30 October 2026.** Keycloak imports the realm when its container is created, and keeps it in the container. A container created before signing in from a browser was fixed holds the old realm, which registers other callbacks, so Keycloak answers `Invalid parameter: redirect_uri`. Recreate it once, which imports the realm of the repository and drops what you changed in Keycloak's administration console:

  ```sh
  docker compose -f deploy/compose/dev/compose.yaml up -d --force-recreate --wait keycloak
  ```

## OIDC clients

| Client | Type | Used by |
| --- | --- | --- |
| `whitetower-console` | Confidential, authorization code with PKCE; secret `whitetower-console-dev-only`, in `secrets/oidc-client-secret`. Redirect URIs: `https://127.0.0.1:8443/auth/callback`, `https://localhost:8443/auth/callback` and `http://localhost:5173/auth/callback`; after a logout, the console's root on each of those origins | The core's backend-for-frontend login (plan P1-03) |
| `wtctl` | Public, authorization code with PKCE and loopback redirect | The CLI login (plan P1-11) |
