# Configuration reference

The `whitetower` server reads a YAML file, named by `--config` or the `WT_CONFIG` variable, then environment variables, which take precedence. Every setting has one: `listeners.console.address` is `WT_LISTENERS_CONSOLE_ADDRESS`. Unknown keys and invalid values stop the server at startup, with a message naming the setting.

Secrets are never values in the configuration: settings ending in `_file` name the files that hold them, and those ending in `_dir` the directories. `whitetower config print` shows the effective configuration.

This page is generated from `internal/platform/config/config.go`; do not edit it by hand. After changing a setting, run `go test ./internal/platform/config -run TestReferenceIsCurrent -update`.

## `listeners`

The network listeners.

### `listeners.console`

The web console and the public REST API, over HTTPS.

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `listeners.console.address` | `WT_LISTENERS_CONSOLE_ADDRESS` | string | `127.0.0.1:8443` | Address to listen on, as host:port. |
| `listeners.console.cert_file` | `WT_LISTENERS_CONSOLE_CERT_FILE` | string | none | PEM file with the certificate chain. Changes are picked up without a restart. |
| `listeners.console.key_file` | `WT_LISTENERS_CONSOLE_KEY_FILE` | string | none | PEM file with the private key. Changes are picked up without a restart. |

### `listeners.machine`

The token endpoint and the module API, over HTTPS with HTTP/2.

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `listeners.machine.address` | `WT_LISTENERS_MACHINE_ADDRESS` | string | `127.0.0.1:9443` | Address to listen on, as host:port. |
| `listeners.machine.cert_file` | `WT_LISTENERS_MACHINE_CERT_FILE` | string | none | PEM file with the certificate chain. Changes are picked up without a restart. |
| `listeners.machine.key_file` | `WT_LISTENERS_MACHINE_KEY_FILE` | string | none | PEM file with the private key. Changes are picked up without a restart. |

### `listeners.operations`

Metrics and health checks, over plain HTTP. Keep it inside the cluster.

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `listeners.operations.address` | `WT_LISTENERS_OPERATIONS_ADDRESS` | string | `127.0.0.1:9090` | Address to listen on, as host:port. |

## `tls`

TLS settings shared by the console and machine listeners.

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `tls.min_version` | `WT_TLS_MIN_VERSION` | string | `1.2` | The oldest TLS version accepted: 1.2 or 1.3. |

## `api`

The public REST API.

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `api.rate_limit` | `WT_API_RATE_LIMIT` | number | `50` | Requests per second that each principal may make on average, and each client address before login. Behind a proxy, every client shares the proxy's address until trusted proxies come (plan P1-12). |
| `api.rate_burst` | `WT_API_RATE_BURST` | integer | `100` | Requests that each principal or client address may make at once, above the average. |

## `database`

The PostgreSQL database. The server connects with the runtime role only; whitetower migrate alone uses the migration role (threat model, DC-3).

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `database.url` | `WT_DATABASE_URL` | string | none | Connection of the runtime role, as a postgres:// URL without the password, such as postgres://whitetower_app@db:5432/whitetower?sslmode=verify-full. Required to serve. |
| `database.password_file` | `WT_DATABASE_PASSWORD_FILE` | string | none | File holding the runtime role's password. It is the only source of the password: PGPASSWORD and .pgpass are ignored. |
| `database.max_connections` | `WT_DATABASE_MAX_CONNECTIONS` | integer | `10` | The most connections of the server's pool. The server opens two more, outside the pool: one listens for notifications from the other replicas, the other holds the locks of the background jobs. |

### `database.migration`

The migration role, which owns the schema.

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `database.migration.url` | `WT_DATABASE_MIGRATION_URL` | string | none | Connection of the migration role, as a postgres:// URL without the password. Required by whitetower migrate; the server never reads it. |
| `database.migration.password_file` | `WT_DATABASE_MIGRATION_PASSWORD_FILE` | string | none | File holding the migration role's password. Mount it only where whitetower migrate runs, such as its init container. |

## `auth`

Human identity, access and sessions (plan P1-03).

### `auth.session`

User session settings (ADR-0009).

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `auth.session.idle_timeout` | `WT_AUTH_SESSION_IDLE_TIMEOUT` | duration | `30m0s` | Inactivity duration before an idle session expires: 30m by default. |
| `auth.session.absolute_lifetime` | `WT_AUTH_SESSION_ABSOLUTE_LIFETIME` | duration | `12h0m0s` | Maximum lifetime of a session regardless of activity: 12h by default. |

### `auth.oidc`

OpenID Connect authentication and backend-for-frontend settings (ADR-0009). Seven of them decide which ID tokens the server accepts, which person a sign-in is and what roles it gives: auth.oidc.issuer, auth.oidc.client_id, auth.oidc.cli_client_id, auth.oidc.allowed_algorithms, auth.oidc.external_id_claim, auth.oidc.groups_claim and auth.oidc.role_mapping. A session keeps the roles of its sign-in and records the hash of those settings but auth.oidc.cli_client_id, and the server refuses a session that other values created, as an expired one. An API token that the CLI's exchange creates records the hash of those settings but auth.oidc.client_id, and the server refuses a token that other values created, as one that does not exist. So once the server restarts, a change of auth.oidc.client_id makes everyone sign in again in the console, a change of auth.oidc.cli_client_id makes everyone log in again with the CLI, and a change of any of the five others does both. Break-glass sessions, which none of them creates, and the API tokens that people and service accounts create, which take their roles at each request, are not affected, and a change of the other settings of this section signs no one out. During a rolling restart, a replica that still runs the settings before refuses the sessions and the CLI's tokens of the replicas that run the new ones, and the other way round, until every replica runs the same.

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `auth.oidc.issuer` | `WT_AUTH_OIDC_ISSUER` | string | none | Issuer URL of the OpenID Connect identity provider, such as https://idp.example.com/realms/whitetower. Empty when OIDC login is disabled. Browsers sign in at it, and without auth.oidc.discovery_url the server also takes the discovery document and the signing keys from it and sends it the client secret and the authorization code, so the URL is https: http only with dev.self_signed_tls, which the development stacks set. After a change and a restart, everyone signs in again, in the console and with the CLI, as the section auth.oidc says. |
| `auth.oidc.discovery_url` | `WT_AUTH_OIDC_DISCOVERY_URL` | string | none | Base URL that the server fetches the identity provider's discovery document from, under /.well-known/openid-configuration, when the server reaches the provider at another address than browsers do, such as http://keycloak:8080/realms/whitetower inside a container network. The document must still name auth.oidc.issuer as its issuer, and ID tokens are verified against auth.oidc.issuer. The server sends the client secret and the authorization code to the endpoints the document names and takes the signing keys from them, so the URL is https when the issuer is. Empty: the issuer. |
| `auth.oidc.ca_file` | `WT_AUTH_OIDC_CA_FILE` | string | none | PEM file with the certificate authorities that sign the identity provider's certificate on the back channel, which carries discovery, the signing keys and the token exchange: auth.oidc.discovery_url, or auth.oidc.issuer without it, when that URL is https. Empty: the system's. |
| `auth.oidc.client_id` | `WT_AUTH_OIDC_CLIENT_ID` | string | none | Client ID of the confidential client in the IdP, which the ID tokens of a sign-in must name as their audience. After a change and a restart, everyone signs in again in the console, and the CLI's tokens are not affected, as the section auth.oidc says. |
| `auth.oidc.cli_client_id` | `WT_AUTH_OIDC_CLI_CLIENT_ID` | string | `wtctl` | Client ID of the public client used by the CLI (wtctl): wtctl by default. The CLI exchanges an ID token of this client for an API token of 12 hours, which records this setting in place of auth.oidc.client_id; the exchange refuses the ID tokens of any other client, auth.oidc.client_id's included. After a change and a restart, everyone logs in again with the CLI, and the console's sessions are not affected, as the section auth.oidc says. |
| `auth.oidc.client_secret_file` | `WT_AUTH_OIDC_CLIENT_SECRET_FILE` | string | none | File with the confidential client secret: the secret never belongs in the configuration file or the environment. |
| `auth.oidc.state_key_file` | `WT_AUTH_OIDC_STATE_KEY_FILE` | string | none | File with the key that signs the state of a sign-in, which the browser keeps in a cookie from the sign-in's start to its end: at least 32 bytes, in base64, as openssl rand -base64 32 writes it. Required when auth.oidc.issuer is set. Every replica reads the same key, so that a sign-in may end on another replica than the one it started on, or after a restart. |
| `auth.oidc.redirect_url` | `WT_AUTH_OIDC_REDIRECT_URL` | string | none | Absolute redirect URL registered with the IdP for this server, such as https://127.0.0.1:8443/auth/callback. After a logout, the IdP sends the browser to the console's root on the origin of this URL, such as https://127.0.0.1:8443/, which the IdP must also register among the client's post-logout redirect URIs: Keycloak refuses a logout to a URI it does not list. |
| `auth.oidc.scopes` | `WT_AUTH_OIDC_SCOPES` | string | `[openid profile email groups]` | Scopes requested during OIDC authorization: openid, profile, email, groups by default. |
| `auth.oidc.groups_claim` | `WT_AUTH_OIDC_GROUPS_CLAIM` | string | `groups` | Claim name in the ID token that contains group memberships: groups by default. After a change and a restart, everyone signs in again, in the console and with the CLI, as the section auth.oidc says. |
| `auth.oidc.external_id_claim` | `WT_AUTH_OIDC_EXTERNAL_ID_CLAIM` | string | `sub` | Claim name in the ID token whose value is the person's external ID, the value that the identity provider sends as externalId through SCIM: sub by default, oid for Microsoft Entra ID. A sign-in finds the principal with this external ID, so that SCIM's deactivation reaches the person who signs in. The claim must be a string that the person cannot change; an ID token without it is refused. After a change and a restart, everyone signs in again, in the console and with the CLI, as the section auth.oidc says. |
| `auth.oidc.role_mapping` | `WT_AUTH_OIDC_ROLE_MAPPING` | string | `map[wt-admins:admin wt-advisory:advisory wt-auditors:auditor wt-operators:operator wt-owners:owner wt-steering:steering wt-users:user]` | Map from IdP group names to White Tower roles (steering, advisory, owner, user, operator, auditor, admin). The order of the groups does not matter. After a change and a restart, everyone signs in again, in the console and with the CLI, as the section auth.oidc says. |
| `auth.oidc.allowed_algorithms` | `WT_AUTH_OIDC_ALLOWED_ALGORITHMS` | string | `[RS256 ES256 ES384 ES512 PS256]` | Allowed signature algorithms for ID tokens: RS256, ES256, ES384, ES512, PS256 by default. Their order does not matter, and neither does an algorithm listed twice. After a change and a restart, everyone signs in again, in the console and with the CLI, as the section auth.oidc says. |

### `auth.breakglass`

Emergency break-glass access settings (plan P1-03, step 9; HUM-06, KIL-08, ST-20).

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `auth.breakglass.enabled` | `WT_AUTH_BREAKGLASS_ENABLED` | boolean | `false` | Whether break-glass emergency access is enabled: false by default. |
| `auth.breakglass.credential_hash_file` | `WT_AUTH_BREAKGLASS_CREDENTIAL_HASH_FILE` | string | none | File with the break-glass credential hash ($wt$1$<salt>$<hash>). Required when break-glass is enabled. |

### `auth.scim`

SCIM 2.0 deprovisioning settings (plan P1-03, step 8; HUM-05, ST-21).

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `auth.scim.enabled` | `WT_AUTH_SCIM_ENABLED` | boolean | `false` | Whether SCIM 2.0 deprovisioning endpoint is enabled: false by default. |
| `auth.scim.token_file` | `WT_AUTH_SCIM_TOKEN_FILE` | string | none | File with the bearer token required to authenticate SCIM requests from the IdP. |

## `machine_identity`

The identity of agents and modules, and the access tokens they obtain (plan P1-05).

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `machine_identity.issuer` | `WT_MACHINE_IDENTITY_ISSUER` | string | none | The URL at which agents and modules reach the machine listener, such as https://whitetower-machine.example.org: the issuer of the access tokens, whose metadata (RFC 8414) and JWKS that listener serves. An https URL with a host and an optional port, and no path. Required to serve. |
| `machine_identity.token_key_dir` | `WT_MACHINE_IDENTITY_TOKEN_KEY_DIR` | string | none | Directory of the private keys that sign access tokens, such as a Kubernetes Secret mounted as one: each file whose name ends in .pem, and does not start with a dot, holds one ECDSA key on P-256 in PKCS #8, as openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 writes it. At most 10 files. Every replica mounts the same keys, and reads the directory again every 10 seconds: a key added is published, then used once every verifier has it (whitetower keys list). Required to serve. |
| `machine_identity.trust_domain` | `WT_MACHINE_IDENTITY_TRUST_DOMAIN` | string | none | The SPIFFE trust domain of the identities of agents and modules, such as whitetower.example.org: an access token's subject is spiffe://<trust domain>/agent/<agent ID> or spiffe://<trust domain>/module/<module ID>. Lowercase letters, digits, dots, dashes and underscores, at most 255 characters. It names identities, not a host: keep it when the machine listener moves. Required to serve. |
| `machine_identity.token_lifetime` | `WT_MACHINE_IDENTITY_TOKEN_LIFETIME` | duration | `5m0s` | How long an access token is valid: 5m by default, from 1m to 15m (ADR-0010). A shorter lifetime shortens the use of a stolen token, and makes more token requests and audit events. |
| `machine_identity.token_rate_limit` | `WT_MACHINE_IDENTITY_TOKEN_RATE_LIMIT` | number | `50` | Token requests per second that each client address may make on average, before the client is authenticated: 50 by default, at most 10000. Behind a proxy or a NAT gateway, every client shares one address until trusted proxies come (plan P1-12). |
| `machine_identity.token_rate_burst` | `WT_MACHINE_IDENTITY_TOKEN_RATE_BURST` | integer | `1000` | Token requests that each client address may make at once, above the average: 1000 by default, from 1 to 100000, so that 1,000 agents behind one address can restart at once. |
| `machine_identity.token_client_rate_limit` | `WT_MACHINE_IDENTITY_TOKEN_CLIENT_RATE_LIMIT` | number | `5` | Token requests per second that each agent or module may make on average, once the signature of its client assertion is verified: 5 by default, at most 1000. Every instance of a module counts as the module. |
| `machine_identity.token_client_rate_burst` | `WT_MACHINE_IDENTITY_TOKEN_CLIENT_RATE_BURST` | integer | `500` | Token requests that each agent or module may make at once, above the average: 500 by default, from 1 to 100000, so that every instance of a module of 500 instances can restart at once. |

## `audit`

The tamper-evident audit log (ADR-0006).

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `audit.origin` | `WT_AUDIT_ORIGIN` | string | none | The audit log's name in its signed checkpoints, unique to the deployment, such as whitetower.example.org/audit: those who keep checkpoints, such as a SIEM, tell logs apart by it. Without spaces or plus signs. |
| `audit.checkpoint_key_file` | `WT_AUDIT_CHECKPOINT_KEY_FILE` | string | none | PEM file with the Ed25519 private key that signs the checkpoints, in PKCS #8, as openssl genpkey -algorithm ed25519 writes it. Keep a copy apart from the database's backups: with the database, the key could sign a rewritten history. |
| `audit.checkpoint_interval` | `WT_AUDIT_CHECKPOINT_INTERVAL` | duration | `1m0s` | How often the audit log signs a checkpoint, when events were sealed since the last one: at most every minute (requirement AUD-03). |

### `audit.export`

Continuous export to external systems (requirement AUD-06).

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `audit.export.poll_interval` | `WT_AUDIT_EXPORT_POLL_INTERVAL` | duration | `1s` | How often the exporter polls for newly sealed leaves when idle. |
| `audit.export.batch_size` | `WT_AUDIT_EXPORT_BATCH_SIZE` | integer | `500` | The largest number of leaves exported in a single batch to a sink. |
| `audit.export.pseudonymize` | `WT_AUDIT_EXPORT_PSEUDONYMIZE` | boolean | `false` | Whether human principal IDs are pseudonymized on export (requirement NFR-20). |
| `audit.export.pseudonym_key_file` | `WT_AUDIT_EXPORT_PSEUDONYM_KEY_FILE` | string | none | Secret key file used to pseudonymize human identifiers with HMAC-SHA256 (requirement NFR-20). |

#### `audit.export.jsonl`

JSON Lines export sink (file with rotation or stdout).

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `audit.export.jsonl.path` | `WT_AUDIT_EXPORT_JSONL_PATH` | string | none | Destination path: a file path for JSON Lines output, or - for stdout. Empty disables the sink. |
| `audit.export.jsonl.max_size_mb` | `WT_AUDIT_EXPORT_JSONL_MAX_SIZE_MB` | integer | `100` | The largest size in megabytes of a JSON Lines export file before it rotates. |
| `audit.export.jsonl.max_backups` | `WT_AUDIT_EXPORT_JSONL_MAX_BACKUPS` | integer | `5` | The most rotated export files to keep. |

#### `audit.export.otlp`

OpenTelemetry log (OTLP/HTTP) export sink.

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `audit.export.otlp.endpoint` | `WT_AUDIT_EXPORT_OTLP_ENDPOINT` | string | none | Base URL of the OTLP/HTTP receiver, such as https://otel-collector:4318; logs are sent to /v1/logs. Empty disables the sink. |
| `audit.export.otlp.ca_file` | `WT_AUDIT_EXPORT_OTLP_CA_FILE` | string | none | PEM file with the certificate authorities that sign the receiver's certificate, for an https endpoint. Empty: the system's. |
| `audit.export.otlp.timeout` | `WT_AUDIT_EXPORT_OTLP_TIMEOUT` | duration | `10s` | Timeout for export HTTP requests. |

### `audit.retention`

Retention and cleanup of old audit events (requirement AUD-07, NFR-10).

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `audit.retention.days` | `WT_AUDIT_RETENTION_DAYS` | integer | `180` | How long audit events are kept before their partitions are dropped, in days: at least 180 days (6 months, requirement NFR-10). 0 disables retention drops. |
| `audit.retention.allow_short` | `WT_AUDIT_RETENTION_ALLOW_SHORT` | boolean | `false` | Explicit override required when setting retention below 180 days (requirement NFR-10). |

## `shutdown`

How the server stops.

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `shutdown.timeout` | `WT_SHUTDOWN_TIMEOUT` | duration | `8s` | How long open requests and streams may take to finish once the server is asked to stop. It stays under 10 s, the shortest lease TTL, so enforcement points reconnect to another replica before their leases run out. |

## `log`

Logging.

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `log.level` | `WT_LOG_LEVEL` | string | `info` | The lowest level logged: debug, info, warn or error. |

## `tracing`

OpenTelemetry tracing.

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `tracing.sample_ratio` | `WT_TRACING_SAMPLE_RATIO` | number | `1` | With an OTLP endpoint, the fraction of new traces that are recorded and exported, from 0 to 1. A request that arrives with a W3C trace context follows its caller's decision. |

### `tracing.otlp`

Where spans are exported.

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `tracing.otlp.endpoint` | `WT_TRACING_OTLP_ENDPOINT` | string | none | Base URL of the receiver, such as https://otel-collector:4318; spans are sent to its /v1/traces path as protobuf. Empty: no span is exported, and tracing makes no connection. |
| `tracing.otlp.ca_file` | `WT_TRACING_OTLP_CA_FILE` | string | none | PEM file with the certificate authorities that sign the receiver's certificate, for an https endpoint. Empty: the system's. |

## `dev`

Settings for development only.

| Key | Environment variable | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `dev.self_signed_tls` | `WT_DEV_SELF_SIGNED_TLS` | boolean | `false` | Serve a self-signed certificate generated at startup on the HTTPS listeners, instead of the certificate files, and accept an http auth.oidc.issuer, as the development identity provider's. For development only: the server logs a warning. |
