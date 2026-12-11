// Package config holds the configuration of the whitetower server: a YAML
// file, overridden by environment variables prefixed WT_, with defaults and
// validation. Secrets are never configuration values: settings name the files
// that hold them (keys ending in _file), or the directories (keys ending in
// _dir).
//
// The comments on the fields below are the configuration reference:
// docs/reference/configuration.md is generated from them (see
// reference_test.go).
package config

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/J466Y/WhiteTower/internal/version"
)

// Config is the configuration of the whitetower server.
type Config struct {
	// The network listeners.
	Listeners Listeners `yaml:"listeners"`
	// TLS settings shared by the console and machine listeners.
	TLS TLS `yaml:"tls"`
	// The public REST API.
	API API `yaml:"api"`
	// The PostgreSQL database. The server connects with the runtime role only; whitetower migrate alone uses the migration role (threat model, DC-3).
	Database Database `yaml:"database"`
	// Human identity, access and sessions (plan P1-03).
	Auth Auth `yaml:"auth"`
	// The identity of agents and modules, and the access tokens they obtain (plan P1-05).
	MachineIdentity MachineIdentity `yaml:"machine_identity"`
	// The tamper-evident audit log (ADR-0006).
	Audit Audit `yaml:"audit"`
	// How the server stops.
	Shutdown Shutdown `yaml:"shutdown"`
	// Logging.
	Log Log `yaml:"log"`
	// OpenTelemetry tracing.
	Tracing Tracing `yaml:"tracing"`
	// Settings for development only.
	Dev Dev `yaml:"dev"`
}

// Listeners are the three network listeners of the architecture: people and
// machines reach the core on separate listeners, which operators can expose
// to different networks.
type Listeners struct {
	// The web console and the public REST API, over HTTPS.
	Console TLSListener `yaml:"console"`
	// The token endpoint and the module API, over HTTPS with HTTP/2.
	Machine TLSListener `yaml:"machine"`
	// Metrics and health checks, over plain HTTP. Keep it inside the cluster.
	Operations Listener `yaml:"operations"`
}

// TLSListener is a listener that serves HTTPS.
type TLSListener struct {
	// Address to listen on, as host:port.
	Address string `yaml:"address"`
	// PEM file with the certificate chain. Changes are picked up without a restart.
	CertFile string `yaml:"cert_file"`
	// PEM file with the private key. Changes are picked up without a restart.
	KeyFile string `yaml:"key_file"`
}

// Listener is a listener that serves plain HTTP.
type Listener struct {
	// Address to listen on, as host:port.
	Address string `yaml:"address"`
}

// TLS holds the TLS settings shared by the HTTPS listeners.
type TLS struct {
	// The oldest TLS version accepted: 1.2 or 1.3.
	MinVersion string `yaml:"min_version"`
}

// API holds the settings of the public REST API.
type API struct {
	// Requests per second that each principal may make on average, and each client address before login. Behind a proxy, every client shares the proxy's address until trusted proxies come (plan P1-12).
	RateLimit float64 `yaml:"rate_limit"`
	// Requests that each principal or client address may make at once, above the average.
	RateBurst int `yaml:"rate_burst"`
}

// Database holds the PostgreSQL settings.
type Database struct {
	// Connection of the runtime role, as a postgres:// URL without the password, such as postgres://whitetower_app@db:5432/whitetower?sslmode=verify-full. Required to serve.
	URL string `yaml:"url"`
	// File holding the runtime role's password. It is the only source of the password: PGPASSWORD and .pgpass are ignored.
	PasswordFile string `yaml:"password_file"`
	// The most connections of the server's pool. The server opens two more, outside the pool: one listens for notifications from the other replicas, the other holds the locks of the background jobs.
	MaxConnections int `yaml:"max_connections"`
	// The migration role, which owns the schema.
	Migration Migration `yaml:"migration"`
}

// Migration is the connection of the migration role, which only whitetower
// migrate reads.
type Migration struct {
	// Connection of the migration role, as a postgres:// URL without the password. Required by whitetower migrate; the server never reads it.
	URL string `yaml:"url"`
	// File holding the migration role's password. Mount it only where whitetower migrate runs, such as its init container.
	PasswordFile string `yaml:"password_file"`
}

// Auth holds human identity, access and session settings (plan P1-03).
type Auth struct {
	// User session settings (ADR-0009).
	Session Session `yaml:"session"`
	// OpenID Connect authentication and backend-for-frontend settings (ADR-0009). Seven of them decide which ID tokens the server accepts, which person a sign-in is and what roles it gives: auth.oidc.issuer, auth.oidc.client_id, auth.oidc.cli_client_id, auth.oidc.allowed_algorithms, auth.oidc.external_id_claim, auth.oidc.groups_claim and auth.oidc.role_mapping. A session keeps the roles of its sign-in and records the hash of those settings but auth.oidc.cli_client_id, and the server refuses a session that other values created, as an expired one. An API token that the CLI's exchange creates records the hash of those settings but auth.oidc.client_id, and the server refuses a token that other values created, as one that does not exist. So once the server restarts, a change of auth.oidc.client_id makes everyone sign in again in the console, a change of auth.oidc.cli_client_id makes everyone log in again with the CLI, and a change of any of the five others does both. Break-glass sessions, which none of them creates, and the API tokens that people and service accounts create, which take their roles at each request, are not affected, and a change of the other settings of this section signs no one out. During a rolling restart, a replica that still runs the settings before refuses the sessions and the CLI's tokens of the replicas that run the new ones, and the other way round, until every replica runs the same.
	OIDC OIDC `yaml:"oidc"`
	// Emergency break-glass access settings (plan P1-03, step 9; HUM-06, KIL-08, ST-20).
	Breakglass Breakglass `yaml:"breakglass"`
	// SCIM 2.0 deprovisioning settings (plan P1-03, step 8; HUM-05, ST-21).
	SCIM SCIM `yaml:"scim"`
}

// SCIM holds SCIM 2.0 deprovisioning settings (plan P1-03, step 8; HUM-05, ST-21).
type SCIM struct {
	// Whether SCIM 2.0 deprovisioning endpoint is enabled: false by default.
	Enabled bool `yaml:"enabled"`
	// File with the bearer token required to authenticate SCIM requests from the IdP.
	TokenFile string `yaml:"token_file"`
}

// Breakglass holds emergency break-glass access settings (plan P1-03, step 9; HUM-06, KIL-08, ST-20).
type Breakglass struct {
	// Whether break-glass emergency access is enabled: false by default.
	Enabled bool `yaml:"enabled"`
	// File with the break-glass credential hash ($wt$1$<salt>$<hash>). Required when break-glass is enabled.
	CredentialHashFile string `yaml:"credential_hash_file"`
}

// OIDC holds OpenID Connect authentication and BFF settings (plan P1-03, step 1; ADR-0009).
type OIDC struct {
	// Issuer URL of the OpenID Connect identity provider, such as https://idp.example.com/realms/whitetower. Empty when OIDC login is disabled. Browsers sign in at it, and without auth.oidc.discovery_url the server also takes the discovery document and the signing keys from it and sends it the client secret and the authorization code, so the URL is https: http only with dev.self_signed_tls, which the development stacks set. After a change and a restart, everyone signs in again, in the console and with the CLI, as the section auth.oidc says.
	Issuer string `yaml:"issuer"`
	// Base URL that the server fetches the identity provider's discovery document from, under /.well-known/openid-configuration, when the server reaches the provider at another address than browsers do, such as http://keycloak:8080/realms/whitetower inside a container network. The document must still name auth.oidc.issuer as its issuer, and ID tokens are verified against auth.oidc.issuer. The server sends the client secret and the authorization code to the endpoints the document names and takes the signing keys from them, so the URL is https when the issuer is. Empty: the issuer.
	DiscoveryURL string `yaml:"discovery_url"`
	// PEM file with the certificate authorities that sign the identity provider's certificate on the back channel, which carries discovery, the signing keys and the token exchange: auth.oidc.discovery_url, or auth.oidc.issuer without it, when that URL is https. Empty: the system's.
	CAFile string `yaml:"ca_file"`
	// Client ID of the confidential client in the IdP, which the ID tokens of a sign-in must name as their audience. After a change and a restart, everyone signs in again in the console, and the CLI's tokens are not affected, as the section auth.oidc says.
	ClientID string `yaml:"client_id"`
	// Client ID of the public client used by the CLI (wtctl): wtctl by default. The CLI exchanges an ID token of this client for an API token of 12 hours, which records this setting in place of auth.oidc.client_id; the exchange refuses the ID tokens of any other client, auth.oidc.client_id's included. After a change and a restart, everyone logs in again with the CLI, and the console's sessions are not affected, as the section auth.oidc says.
	CLIClientID string `yaml:"cli_client_id"`
	// File with the confidential client secret: the secret never belongs in the configuration file or the environment.
	ClientSecretFile string `yaml:"client_secret_file"`
	// File with the key that signs the state of a sign-in, which the browser keeps in a cookie from the sign-in's start to its end: at least 32 bytes, in base64, as openssl rand -base64 32 writes it. Required when auth.oidc.issuer is set. Every replica reads the same key, so that a sign-in may end on another replica than the one it started on, or after a restart.
	StateKeyFile string `yaml:"state_key_file"`
	// Absolute redirect URL registered with the IdP for this server, such as https://127.0.0.1:8443/auth/callback. After a logout, the IdP sends the browser to the console's root on the origin of this URL, such as https://127.0.0.1:8443/, which the IdP must also register among the client's post-logout redirect URIs: Keycloak refuses a logout to a URI it does not list.
	RedirectURL string `yaml:"redirect_url"`
	// Scopes requested during OIDC authorization: openid, profile, email, groups by default.
	Scopes []string `yaml:"scopes"`
	// Claim name in the ID token that contains group memberships: groups by default. After a change and a restart, everyone signs in again, in the console and with the CLI, as the section auth.oidc says.
	GroupsClaim string `yaml:"groups_claim"`
	// Claim name in the ID token whose value is the person's external ID, the value that the identity provider sends as externalId through SCIM: sub by default, oid for Microsoft Entra ID. A sign-in finds the principal with this external ID, so that SCIM's deactivation reaches the person who signs in. The claim must be a string that the person cannot change; an ID token without it is refused. After a change and a restart, everyone signs in again, in the console and with the CLI, as the section auth.oidc says.
	ExternalIDClaim string `yaml:"external_id_claim"`
	// Map from IdP group names to White Tower roles (steering, advisory, owner, user, operator, auditor, admin). The order of the groups does not matter. After a change and a restart, everyone signs in again, in the console and with the CLI, as the section auth.oidc says.
	RoleMapping map[string]string `yaml:"role_mapping"`
	// Allowed signature algorithms for ID tokens: RS256, ES256, ES384, ES512, PS256 by default. Their order does not matter, and neither does an algorithm listed twice. After a change and a restart, everyone signs in again, in the console and with the CLI, as the section auth.oidc says.
	AllowedAlgorithms []string `yaml:"allowed_algorithms"`
}

// MachineIdentity holds the settings of the identity of agents and modules.
type MachineIdentity struct {
	// The URL at which agents and modules reach the machine listener, such as https://whitetower-machine.example.org: the issuer of the access tokens, whose metadata (RFC 8414) and JWKS that listener serves. An https URL with a host and an optional port, and no path. Required to serve.
	Issuer string `yaml:"issuer"`
	// Directory of the private keys that sign access tokens, such as a Kubernetes Secret mounted as one: each file whose name ends in .pem, and does not start with a dot, holds one ECDSA key on P-256 in PKCS #8, as openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 writes it. At most 10 files. Every replica mounts the same keys, and reads the directory again every 10 seconds: a key added is published, then used once every verifier has it (whitetower keys list). Required to serve.
	TokenKeyDir string `yaml:"token_key_dir"`
	// The SPIFFE trust domain of the identities of agents and modules, such as whitetower.example.org: an access token's subject is spiffe://<trust domain>/agent/<agent ID> or spiffe://<trust domain>/module/<module ID>. Lowercase letters, digits, dots, dashes and underscores, at most 255 characters. It names identities, not a host: keep it when the machine listener moves. Required to serve.
	TrustDomain string `yaml:"trust_domain"`
	// How long an access token is valid: 5m by default, from 1m to 15m (ADR-0010). A shorter lifetime shortens the use of a stolen token, and makes more token requests and audit events.
	TokenLifetime time.Duration `yaml:"token_lifetime"`
	// Token requests per second that each client address may make on average, before the client is authenticated: 50 by default, at most 10000. Behind a proxy or a NAT gateway, every client shares one address until trusted proxies come (plan P1-12).
	TokenRateLimit float64 `yaml:"token_rate_limit"`
	// Token requests that each client address may make at once, above the average: 1000 by default, from 1 to 100000, so that 1,000 agents behind one address can restart at once.
	TokenRateBurst int `yaml:"token_rate_burst"`
	// Token requests per second that each agent or module may make on average, once the signature of its client assertion is verified: 5 by default, at most 1000. Every instance of a module counts as the module.
	TokenClientRateLimit float64 `yaml:"token_client_rate_limit"`
	// Token requests that each agent or module may make at once, above the average: 500 by default, from 1 to 100000, so that every instance of a module of 500 instances can restart at once.
	TokenClientRateBurst int `yaml:"token_client_rate_burst"`
}

// Session holds the settings for human user sessions (ADR-0009).
type Session struct {
	// Inactivity duration before an idle session expires: 30m by default.
	IdleTimeout time.Duration `yaml:"idle_timeout"`
	// Maximum lifetime of a session regardless of activity: 12h by default.
	AbsoluteLifetime time.Duration `yaml:"absolute_lifetime"`
}

// Shutdown holds how the server stops.
type Shutdown struct {
	// How long open requests and streams may take to finish once the server is asked to stop. It stays under 10 s, the shortest lease TTL, so enforcement points reconnect to another replica before their leases run out.
	Timeout time.Duration `yaml:"timeout"`
}

// Log holds the logging settings.
type Log struct {
	// The lowest level logged: debug, info, warn or error.
	Level string `yaml:"level"`
}

// Tracing holds the OpenTelemetry tracing settings. Every request gets a span,
// whose trace ID reaches the logs; spans leave the server only when an OTLP
// endpoint is set.
type Tracing struct {
	// With an OTLP endpoint, the fraction of new traces that are recorded and exported, from 0 to 1. A request that arrives with a W3C trace context follows its caller's decision.
	SampleRatio float64 `yaml:"sample_ratio"`
	// Where spans are exported.
	OTLP OTLP `yaml:"otlp"`
}

// OTLP is an OTLP/HTTP receiver, such as an OpenTelemetry collector.
type OTLP struct {
	// Base URL of the receiver, such as https://otel-collector:4318; spans are sent to its /v1/traces path as protobuf. Empty: no span is exported, and tracing makes no connection.
	Endpoint string `yaml:"endpoint"`
	// PEM file with the certificate authorities that sign the receiver's certificate, for an https endpoint. Empty: the system's.
	CAFile string `yaml:"ca_file"`
}

// Audit holds the settings of the audit log.
type Audit struct {
	// The audit log's name in its signed checkpoints, unique to the deployment, such as whitetower.example.org/audit: those who keep checkpoints, such as a SIEM, tell logs apart by it. Without spaces or plus signs.
	Origin string `yaml:"origin"`
	// PEM file with the Ed25519 private key that signs the checkpoints, in PKCS #8, as openssl genpkey -algorithm ed25519 writes it. Keep a copy apart from the database's backups: with the database, the key could sign a rewritten history.
	CheckpointKeyFile string `yaml:"checkpoint_key_file"`
	// How often the audit log signs a checkpoint, when events were sealed since the last one: at most every minute (requirement AUD-03).
	CheckpointInterval time.Duration `yaml:"checkpoint_interval"`
	// Continuous export to external systems (requirement AUD-06).
	Export AuditExport `yaml:"export"`
	// Retention and cleanup of old audit events (requirement AUD-07, NFR-10).
	Retention AuditRetention `yaml:"retention"`
}

// MinRetentionDays is the minimum retention period in days without an explicit override (NFR-10).
const MinRetentionDays = 180

// AuditRetention holds settings for dropping old audit events (plan P1-02, step 9).
type AuditRetention struct {
	// How long audit events are kept before their partitions are dropped, in days: at least 180 days (6 months, requirement NFR-10). 0 disables retention drops.
	Days int `yaml:"days"`
	// Explicit override required when setting retention below 180 days (requirement NFR-10).
	AllowShort bool `yaml:"allow_short"`
}

// AuditExport holds settings for continuous export of sealed events to external systems.
type AuditExport struct {
	// How often the exporter polls for newly sealed leaves when idle.
	PollInterval time.Duration `yaml:"poll_interval"`
	// The largest number of leaves exported in a single batch to a sink.
	BatchSize int `yaml:"batch_size"`
	// Whether human principal IDs are pseudonymized on export (requirement NFR-20).
	Pseudonymize bool `yaml:"pseudonymize"`
	// Secret key file used to pseudonymize human identifiers with HMAC-SHA256 (requirement NFR-20).
	PseudonymKeyFile string `yaml:"pseudonym_key_file"`
	// JSON Lines export sink (file with rotation or stdout).
	JSONL JSONLSink `yaml:"jsonl"`
	// OpenTelemetry log (OTLP/HTTP) export sink.
	OTLP OTLPSink `yaml:"otlp"`
}

// JSONLSink holds the settings of the JSON Lines export sink.
type JSONLSink struct {
	// Destination path: a file path for JSON Lines output, or - for stdout. Empty disables the sink.
	Path string `yaml:"path"`
	// The largest size in megabytes of a JSON Lines export file before it rotates.
	MaxSizeMB int `yaml:"max_size_mb"`
	// The most rotated export files to keep.
	MaxBackups int `yaml:"max_backups"`
}

// OTLPSink holds the settings of the OpenTelemetry log export sink.
type OTLPSink struct {
	// Base URL of the OTLP/HTTP receiver, such as https://otel-collector:4318; logs are sent to /v1/logs. Empty disables the sink.
	Endpoint string `yaml:"endpoint"`
	// PEM file with the certificate authorities that sign the receiver's certificate, for an https endpoint. Empty: the system's.
	CAFile string `yaml:"ca_file"`
	// Timeout for export HTTP requests.
	Timeout time.Duration `yaml:"timeout"`
}

// MaxCheckpointInterval is the longest wait for a checkpoint that
// requirement AUD-03 allows.
const MaxCheckpointInterval = time.Minute

// Dev holds settings for development only.
type Dev struct {
	// Serve a self-signed certificate generated at startup on the HTTPS listeners, instead of the certificate files, and accept an http auth.oidc.issuer, as the development identity provider's. For development only: the server logs a warning.
	SelfSignedTLS bool `yaml:"self_signed_tls"`
}

// The bounds of an access token's lifetime (ADR-0010): 15 minutes at most,
// which the time that a retired token key stays published covers.
const (
	MinTokenLifetime = time.Minute
	MaxTokenLifetime = 15 * time.Minute
)

// trustDomain is the form of a SPIFFE trust domain name.
var trustDomain = regexp.MustCompile(`^[a-z0-9._-]{1,255}$`)

// MaxShutdownTimeout is the shortest lease TTL (requirement NFR-05): a
// shutdown must end before any enforcement point's lease can expire.
const MaxShutdownTimeout = 10 * time.Second

// Defaults returns the configuration used where nothing else is set. The
// listeners bind to the loopback interface; container images and charts set
// the addresses they need.
func Defaults() Config {
	return Config{
		Listeners: Listeners{
			Console:    TLSListener{Address: "127.0.0.1:8443"},
			Machine:    TLSListener{Address: "127.0.0.1:9443"},
			Operations: Listener{Address: "127.0.0.1:9090"},
		},
		TLS:      TLS{MinVersion: "1.2"},
		API:      API{RateLimit: 50, RateBurst: 100},
		Database: Database{MaxConnections: 10},
		MachineIdentity: MachineIdentity{
			TokenLifetime:  5 * time.Minute,
			TokenRateLimit: 50, TokenRateBurst: 1000,
			TokenClientRateLimit: 5, TokenClientRateBurst: 500,
		},
		Auth: Auth{
			Session: Session{
				IdleTimeout:      30 * time.Minute,
				AbsoluteLifetime: 12 * time.Hour,
			},
			OIDC: OIDC{
				CLIClientID:       "wtctl",
				Scopes:            []string{"openid", "profile", "email", "groups"},
				GroupsClaim:       "groups",
				ExternalIDClaim:   "sub",
				AllowedAlgorithms: []string{"RS256", "ES256", "ES384", "ES512", "PS256"},
				RoleMapping: map[string]string{
					"wt-steering":  "steering",
					"wt-advisory":  "advisory",
					"wt-owners":    "owner",
					"wt-users":     "user",
					"wt-operators": "operator",
					"wt-auditors":  "auditor",
					"wt-admins":    "admin",
				},
			},
			Breakglass: Breakglass{
				Enabled: false,
			},
			SCIM: SCIM{
				Enabled: false,
			},
		},
		Audit: Audit{
			CheckpointInterval: MaxCheckpointInterval,
			Export: AuditExport{
				PollInterval: time.Second,
				BatchSize:    500,
				JSONL: JSONLSink{
					MaxSizeMB:  100,
					MaxBackups: 5,
				},
				OTLP: OTLPSink{
					Timeout: 10 * time.Second,
				},
			},
			Retention: AuditRetention{
				Days: MinRetentionDays,
			},
		},
		Shutdown: Shutdown{Timeout: 8 * time.Second},
		Log:      Log{Level: "info"},
		Tracing:  Tracing{SampleRatio: 1},
	}
}

// CheckServe returns what the server needs beyond valid values: its
// certificates, or the development certificate, and the runtime role's
// connection. A release build also refuses every development setting. Each
// problem names its setting.
func (c Config) CheckServe() error {
	errs := c.checkDevelopment(version.Get().Release())
	if !c.Dev.SelfSignedTLS {
		for _, l := range []struct {
			name string
			TLSListener
		}{{"console", c.Listeners.Console}, {"machine", c.Listeners.Machine}} {
			if l.CertFile == "" {
				errs = append(errs, fmt.Errorf("listeners.%s.cert_file: required, unless dev.self_signed_tls is set", l.name))
			}
			if l.KeyFile == "" {
				errs = append(errs, fmt.Errorf("listeners.%s.key_file: required, unless dev.self_signed_tls is set", l.name))
			}
		}
	}
	if c.Database.URL == "" {
		errs = append(errs, errors.New("database.url: required to serve"))
	}
	if c.Audit.Origin == "" {
		errs = append(errs, errors.New("audit.origin: required to serve: the audit log's name in its checkpoints"))
	}
	if c.Audit.CheckpointKeyFile == "" {
		errs = append(errs, errors.New("audit.checkpoint_key_file: required to serve: the key that signs the audit log's checkpoints"))
	}
	if c.Audit.Export.Pseudonymize && c.Audit.Export.PseudonymKeyFile == "" {
		errs = append(errs, errors.New("audit.export.pseudonym_key_file: required when audit.export.pseudonymize is true"))
	}
	if c.Auth.OIDC.Issuer != "" && c.Auth.OIDC.ClientSecretFile == "" {
		errs = append(errs, errors.New("auth.oidc.client_secret_file: required when auth.oidc.issuer is set"))
	}
	if c.Auth.OIDC.Issuer != "" && c.Auth.OIDC.StateKeyFile == "" {
		errs = append(errs, errors.New("auth.oidc.state_key_file: required when auth.oidc.issuer is set: every replica signs the state of a sign-in with its key"))
	}
	if c.Auth.Breakglass.Enabled && c.Auth.Breakglass.CredentialHashFile == "" {
		errs = append(errs, errors.New("auth.breakglass.credential_hash_file: required when auth.breakglass.enabled is true"))
	}
	if c.MachineIdentity.Issuer == "" {
		errs = append(errs, errors.New("machine_identity.issuer: required to serve: the issuer of the access tokens"))
	}
	if c.MachineIdentity.TokenKeyDir == "" {
		errs = append(errs, errors.New("machine_identity.token_key_dir: required to serve: the keys that sign access tokens"))
	}
	if c.MachineIdentity.TrustDomain == "" {
		errs = append(errs, errors.New("machine_identity.trust_domain: required to serve: the trust domain of the identities of agents and modules"))
	}
	return errors.Join(errs...)
}

// checkDevelopment refuses, in a release build, every development setting
// that is set: whatever dev holds, now or later, is for development only
// (threat model, T-61).
func (c Config) checkDevelopment(release bool) []error {
	if !release {
		return nil
	}
	var errs []error
	for _, s := range settings(reflect.ValueOf(c.Dev), []string{"dev"}) {
		if !s.Value.IsZero() {
			errs = append(errs, fmt.Errorf("%s: for development only; a release build refuses it (threat model, T-61)", s.Key()))
		}
	}
	return errs
}

// CheckMigrate returns what whitetower migrate needs beyond valid values:
// the migration role's connection.
func (c Config) CheckMigrate() error {
	if c.Database.Migration.URL == "" {
		return errors.New("database.migration.url: required to migrate")
	}
	return nil
}

// Validate checks the values of the configuration and returns every problem
// found, each naming its setting. What a command needs besides, such as the
// server's certificates, CheckServe and CheckMigrate check.
func (c Config) Validate() error {
	var errs []error
	add := func(key, format string, args ...any) {
		errs = append(errs, fmt.Errorf("%s: %s", key, fmt.Sprintf(format, args...)))
	}

	// An empty host means every interface.
	checkAddress := func(key, addr string) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			add(key, "%q is not host:port", addr)
			return
		}
		if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
			add(key, "%q has no valid port", addr)
		}
	}
	checkAddress("listeners.console.address", c.Listeners.Console.Address)
	checkAddress("listeners.machine.address", c.Listeners.Machine.Address)
	checkAddress("listeners.operations.address", c.Listeners.Operations.Address)

	if _, err := c.TLS.Version(); err != nil {
		add("tls.min_version", "%v", err)
	}
	if r := c.API.RateLimit; !(r > 0 && r <= 100_000) {
		add("api.rate_limit", "%v: want more than 0 and at most 100000 requests per second", r)
	}
	if b := c.API.RateBurst; b < 1 || b > 100_000 {
		add("api.rate_burst", "%d: want 1 to 100000", b)
	}
	if u := c.Database.URL; u != "" {
		if err := checkDatabaseURL(u); err != nil {
			add("database.url", "%v", err)
		}
	}
	if n := c.Database.MaxConnections; n < 1 || n > 1000 {
		add("database.max_connections", "%d: want 1 to 1000", n)
	}
	if c.Auth.Session.IdleTimeout < time.Minute || c.Auth.Session.IdleTimeout > 24*time.Hour {
		add("auth.session.idle_timeout", "%v: want 1m to 24h", c.Auth.Session.IdleTimeout)
	}
	if c.Auth.Session.AbsoluteLifetime < time.Minute || c.Auth.Session.AbsoluteLifetime > 7*24*time.Hour {
		add("auth.session.absolute_lifetime", "%v: want 1m to 168h", c.Auth.Session.AbsoluteLifetime)
	}
	if c.Auth.Session.IdleTimeout > c.Auth.Session.AbsoluteLifetime {
		add("auth.session.idle_timeout", "cannot be longer than auth.session.absolute_lifetime")
	}
	if c.Auth.OIDC.Issuer != "" {
		// A release build refuses dev.self_signed_tls (threat model, T-61),
		// so it refuses an http issuer too (T-13).
		if u, err := url.Parse(c.Auth.OIDC.Issuer); err == nil && u.Scheme == "http" && !c.Dev.SelfSignedTLS {
			add("auth.oidc.issuer", "want https, unless dev.self_signed_tls is set: browsers sign in at the issuer, and the server takes the signing keys from it (threat model, T-13)")
		}
		if c.Auth.OIDC.ClientID == "" {
			add("auth.oidc.client_id", "required when auth.oidc.issuer is set")
		}
		if r := c.Auth.OIDC.RedirectURL; r == "" {
			add("auth.oidc.redirect_url", "required when auth.oidc.issuer is set")
		} else if u, err := url.Parse(r); err != nil || u.Scheme == "" || u.Host == "" {
			// The server takes the origin of a logout's return from it.
			add("auth.oidc.redirect_url", "want an absolute URL, such as https://127.0.0.1:8443/auth/callback")
		}
		for group, role := range c.Auth.OIDC.RoleMapping {
			switch role {
			case "steering", "advisory", "owner", "user", "operator", "auditor", "admin":
			default:
				add("auth.oidc.role_mapping", "%q: mapped role %q is not a valid role", group, role)
			}
		}
		for _, alg := range c.Auth.OIDC.AllowedAlgorithms {
			switch alg {
			case "none":
				add("auth.oidc.allowed_algorithms", "algorithm 'none' is forbidden (threat model, T-13)")
			case "HS256", "HS384", "HS512":
				add("auth.oidc.allowed_algorithms", "%q: symmetric HMAC algorithms are forbidden for OIDC ID tokens (threat model, T-13)", alg)
			}
		}
	}
	if u := c.Auth.OIDC.DiscoveryURL; u != "" {
		if err := checkDiscoveryURL(u, c.Auth.OIDC.Issuer); err != nil {
			add("auth.oidc.discovery_url", "%v", err)
		}
	}
	if c.Auth.OIDC.CAFile != "" {
		backChannel := c.Auth.OIDC.DiscoveryURL
		if backChannel == "" {
			backChannel = c.Auth.OIDC.Issuer
		}
		if u, err := url.Parse(backChannel); backChannel == "" || err != nil || u.Scheme != "https" {
			add("auth.oidc.ca_file", "set it only with an https back channel: auth.oidc.discovery_url, or auth.oidc.issuer without it")
		}
	}
	if c.Auth.Breakglass.Enabled && c.Auth.Breakglass.CredentialHashFile == "" {
		add("auth.breakglass.credential_hash_file", "required when auth.breakglass.enabled is true")
	}
	if c.Auth.SCIM.Enabled && c.Auth.SCIM.TokenFile == "" {
		add("auth.scim.token_file", "required when auth.scim.enabled is true")
	}
	if i := c.MachineIdentity.Issuer; i != "" {
		if err := checkIssuer(i); err != nil {
			add("machine_identity.issuer", "%v", err)
		}
	}
	if d := c.MachineIdentity.TrustDomain; d != "" && !trustDomain.MatchString(d) {
		add("machine_identity.trust_domain", "%q: want lowercase letters, digits, dots, dashes and underscores, at most 255 characters", d)
	}
	if l := c.MachineIdentity.TokenLifetime; l < MinTokenLifetime || l > MaxTokenLifetime {
		add("machine_identity.token_lifetime", "%s: want from %s to %s", l, MinTokenLifetime, MaxTokenLifetime)
	}
	if r := c.MachineIdentity.TokenRateLimit; !(r > 0 && r <= 10_000) {
		add("machine_identity.token_rate_limit", "%v: want more than 0 and at most 10000 requests per second", r)
	}
	if b := c.MachineIdentity.TokenRateBurst; b < 1 || b > 100_000 {
		add("machine_identity.token_rate_burst", "%d: want 1 to 100000", b)
	}
	if r := c.MachineIdentity.TokenClientRateLimit; !(r > 0 && r <= 1000) {
		add("machine_identity.token_client_rate_limit", "%v: want more than 0 and at most 1000 requests per second", r)
	}
	if b := c.MachineIdentity.TokenClientRateBurst; b < 1 || b > 100_000 {
		add("machine_identity.token_client_rate_burst", "%d: want 1 to 100000", b)
	}
	if u := c.Database.Migration.URL; u != "" {
		if err := checkDatabaseURL(u); err != nil {
			add("database.migration.url", "%v", err)
		}
	}
	if t := c.Shutdown.Timeout; t <= 0 || t >= MaxShutdownTimeout {
		add("shutdown.timeout", "%s: must be more than 0 and less than %s, the shortest lease TTL", t, MaxShutdownTimeout)
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		add("log.level", "%q: want debug, info, warn or error", c.Log.Level)
	}
	if r := c.Tracing.SampleRatio; !(r >= 0 && r <= 1) {
		add("tracing.sample_ratio", "%v: want a number from 0 to 1", r)
	}
	if e := c.Tracing.OTLP.Endpoint; e != "" {
		if err := checkEndpoint(e); err != nil {
			add("tracing.otlp.endpoint", "%v", err)
		}
	}
	if c.Tracing.OTLP.CAFile != "" && !strings.HasPrefix(c.Tracing.OTLP.Endpoint, "https://") {
		add("tracing.otlp.ca_file", "set it only with an https endpoint")
	}
	if o := c.Audit.Origin; len(o) > 255 || strings.ContainsFunc(o, func(r rune) bool { return r <= ' ' || r == '+' || r > '~' }) {
		add("audit.origin", "%q: want printable ASCII without spaces or plus signs, at most 255 characters", o)
	}
	if i := c.Audit.CheckpointInterval; i < time.Second || i > MaxCheckpointInterval {
		add("audit.checkpoint_interval", "%s: want from 1s to %s", i, MaxCheckpointInterval)
	}
	if c.Audit.Export.PollInterval < 0 {
		add("audit.export.poll_interval", "cannot be negative")
	}
	if c.Audit.Export.BatchSize < 0 {
		add("audit.export.batch_size", "cannot be negative")
	}
	if e := c.Audit.Export.OTLP.Endpoint; e != "" {
		if err := checkEndpoint(e); err != nil {
			add("audit.export.otlp.endpoint", "%v", err)
		}
	}
	if c.Audit.Export.OTLP.CAFile != "" && !strings.HasPrefix(c.Audit.Export.OTLP.Endpoint, "https://") {
		add("audit.export.otlp.ca_file", "set it only with an https endpoint")
	}
	if c.Audit.Retention.Days < 0 {
		add("audit.retention.days", "cannot be negative")
	} else if c.Audit.Retention.Days > 0 && c.Audit.Retention.Days < MinRetentionDays && !c.Audit.Retention.AllowShort {
		add("audit.retention.days", "%d: cannot be less than %d days without audit.retention.allow_short (requirement NFR-10)", c.Audit.Retention.Days, MinRetentionDays)
	}
	return errors.Join(errs...)
}

// checkDatabaseURL accepts a postgres:// URL that holds no password: the
// password comes from a file. Its errors never repeat the URL.
func checkDatabaseURL(s string) error {
	u, err := url.Parse(s)
	switch {
	case err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql"):
		return errors.New("want a postgres:// URL")
	case u.User != nil:
		if _, ok := u.User.Password(); ok {
			return errors.New("the URL holds a password: put it in the password file")
		}
	}
	for key := range u.Query() {
		if key == "password" || key == "sslpassword" {
			return fmt.Errorf("the URL holds a %s: put the password in the password file", key)
		}
	}
	return nil
}

// checkIssuer accepts the issuer of the access tokens: an https URL with a
// host and an optional port, and nothing else. A path would come after the
// well-known segment of the metadata's URL (RFC 8414, section 3), and the
// module API's resource is the issuer's URL with its own path.
func checkIssuer(s string) error {
	u, err := url.Parse(s)
	switch {
	case err != nil || len(s) > 255:
		return errors.New("not a valid URL of at most 255 characters")
	case u.Scheme != "https" || u.Host == "" || u.Opaque != "":
		return errors.New("want an https URL with a host, such as https://whitetower-machine.example.org")
	case u.User != nil:
		return errors.New("the URL holds credentials")
	case u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return errors.New("want a host and an optional port only: no path, query or fragment")
	}
	if _, port, err := net.SplitHostPort(u.Host); err == nil {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return errors.New("the URL has no valid port")
		}
	}
	return nil
}

// checkEndpoint accepts the base URL of a service that the server calls, such
// as an OTLP/HTTP receiver. Its errors never repeat the URL, which could hold a
// credential.
func checkEndpoint(s string) error {
	u, err := url.Parse(s)
	switch {
	case err != nil:
		return errors.New("not a valid URL")
	case u.User != nil:
		return errors.New("the URL holds credentials, which do not belong in the configuration")
	case u.Scheme != "http" && u.Scheme != "https":
		return errors.New("want an http or https URL")
	case u.Host == "":
		return errors.New("the URL has no host")
	// An empty query or fragment parses to nothing, but a client that appends
	// a path to the URL appends it after them.
	case strings.ContainsAny(s, "?#"):
		return errors.New("want a base URL, without a query or a fragment")
	}
	return nil
}

// checkDiscoveryURL accepts the base URL that the server reaches an identity
// provider at when it is not the issuer: a back channel, which carries the
// client secret, the authorization code and the signing keys. Its errors never
// repeat either URL.
func checkDiscoveryURL(s, issuer string) error {
	if issuer == "" {
		return errors.New("set it only with auth.oidc.issuer")
	}
	if err := checkEndpoint(s); err != nil {
		return err
	}
	u, _ := url.Parse(s) // checkEndpoint parsed it.
	iss, err := url.Parse(issuer)
	switch {
	case err == nil && iss.Scheme == "https" && u.Scheme != "https":
		return errors.New("want https, as auth.oidc.issuer is: the back channel carries the client secret, the authorization code and the signing keys")
	case strings.TrimSuffix(s, "/") == strings.TrimSuffix(issuer, "/"):
		return errors.New("the same as auth.oidc.issuer: leave it empty")
	case strings.HasSuffix(strings.TrimSuffix(u.Path, "/"), "/.well-known/openid-configuration"):
		return errors.New("want the base URL that /.well-known/openid-configuration follows, not the document's URL")
	}
	return nil
}

// Version returns the minimum TLS version as a crypto/tls constant.
func (t TLS) Version() (uint16, error) {
	switch t.MinVersion {
	case "1.2":
		return tls.VersionTLS12, nil
	case "1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("%q: want 1.2 or 1.3", t.MinVersion)
	}
}
