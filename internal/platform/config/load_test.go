package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "whitetower.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEachCommandChecksWhatItNeeds(t *testing.T) {
	if err := Defaults().Validate(); err != nil {
		t.Fatalf("the defaults hold invalid values: %v", err)
	}

	err := Defaults().CheckServe()
	for _, key := range []string{
		"listeners.console.cert_file", "listeners.console.key_file",
		"listeners.machine.cert_file", "listeners.machine.key_file", "database.url",
		"audit.origin", "audit.checkpoint_key_file", "machine_identity.issuer", "machine_identity.token_key_dir",
		"machine_identity.trust_domain",
	} {
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("serving with the defaults: error %v, want it to name %s", err, key)
		}
	}
	cfg := Defaults()
	cfg.Dev.SelfSignedTLS = true
	cfg.Database.URL = "postgres://whitetower_app@db/whitetower"
	cfg.Audit.Origin, cfg.Audit.CheckpointKeyFile = "whitetower.example.org/audit", "/run/secrets/audit-checkpoint-key"
	cfg.MachineIdentity.Issuer, cfg.MachineIdentity.TokenKeyDir = "https://whitetower-machine.example.org", "/run/secrets/token-signing-keys"
	cfg.MachineIdentity.TrustDomain = "whitetower.example.org"
	if err := cfg.CheckServe(); err != nil {
		t.Errorf("serving with development TLS and a database: %v", err)
	}

	// A development build, as the tests are, serves with development
	// settings; a release build refuses each one that is set, by name.
	if errs := cfg.checkDevelopment(true); len(errs) != 1 ||
		!strings.Contains(errs[0].Error(), "dev.self_signed_tls: for development only; a release build refuses it") {
		t.Errorf("a release build with development TLS: %v", errs)
	}
	if errs := Defaults().checkDevelopment(true); len(errs) != 0 {
		t.Errorf("a release build without development settings: %v", errs)
	}

	// OIDC sign-in needs the client's secret, and the key that every replica
	// signs the state of a sign-in with.
	cfg.Auth.OIDC.Issuer = "https://idp.example.test/realms/whitetower"
	err = cfg.CheckServe()
	for _, key := range []string{"auth.oidc.client_secret_file", "auth.oidc.state_key_file"} {
		if err == nil || !strings.Contains(err.Error(), key+": required when auth.oidc.issuer is set") {
			t.Errorf("serving OIDC sign-in without its files: error %v, want it to name %s", err, key)
		}
	}
	cfg.Auth.OIDC.ClientSecretFile, cfg.Auth.OIDC.StateKeyFile = "/run/secrets/oidc-client-secret", "/run/secrets/oidc-state-key"
	if err := cfg.CheckServe(); err != nil {
		t.Errorf("serving OIDC sign-in with its files: %v", err)
	}

	if err := Defaults().CheckMigrate(); err == nil || !strings.Contains(err.Error(), "database.migration.url") {
		t.Errorf("migrating with the defaults: error %v, want it to name database.migration.url", err)
	}
	// whitetower migrate needs no certificate, and no runtime role.
	cfg = Defaults()
	cfg.Database.Migration.URL = "postgres://whitetower_migrator@db/whitetower"
	if err := cfg.CheckMigrate(); err != nil {
		t.Errorf("migrating without certificates: %v", err)
	}
}

func TestLoadPrecedence(t *testing.T) {
	path := writeFile(t, `
listeners:
  console:
    address: "0.0.0.0:8443"
    cert_file: /etc/whitetower/console.crt
    key_file: /etc/whitetower/console.key
  machine:
    cert_file: /etc/whitetower/machine.crt
    key_file: /etc/whitetower/machine.key
shutdown:
  timeout: 5s
`)
	cfg, err := Load(path, []string{
		"WT_LISTENERS_CONSOLE_ADDRESS=:18443",
		"WT_LOG_LEVEL=debug",
		"OTHER_VARIABLE=ignored",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Listeners.Console.Address; got != ":18443" {
		t.Errorf("console address %q: the environment must win over the file", got)
	}
	if got := cfg.Shutdown.Timeout; got != 5*time.Second {
		t.Errorf("shutdown timeout %s: the file must win over the default", got)
	}
	if got := cfg.Listeners.Machine.Address; got != "127.0.0.1:9443" {
		t.Errorf("machine address %q: unset settings keep their default", got)
	}
	if got := cfg.Log.Level; got != "debug" {
		t.Errorf("log level %q", got)
	}
}

func TestLoadWithoutFile(t *testing.T) {
	cfg, err := Load("", []string{"WT_DEV_SELF_SIGNED_TLS=true", "WT_SHUTDOWN_TIMEOUT=3s"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Dev.SelfSignedTLS || cfg.Shutdown.Timeout != 3*time.Second {
		t.Fatalf("got %+v", cfg)
	}
}

func TestLoadRejectsUnknownKeys(t *testing.T) {
	path := writeFile(t, "listeners:\n  console:\n    no_such_setting: \":8443\"\n")
	_, err := Load(path, nil)
	if err == nil || !strings.Contains(err.Error(), "no_such_setting") {
		t.Fatalf("error %v, want it to name the unknown key", err)
	}
}

func TestLoadNamesTheBadSetting(t *testing.T) {
	tests := []struct {
		name    string
		environ []string
		want    string
	}{
		{"address", []string{"WT_LISTENERS_MACHINE_ADDRESS=9443"}, "listeners.machine.address"},
		{"port", []string{"WT_LISTENERS_OPERATIONS_ADDRESS=127.0.0.1:http"}, "listeners.operations.address"},
		{"TLS version", []string{"WT_TLS_MIN_VERSION=1.1"}, "tls.min_version"},
		{"shutdown too long", []string{"WT_SHUTDOWN_TIMEOUT=10s"}, "shutdown.timeout"},
		{"shutdown zero", []string{"WT_SHUTDOWN_TIMEOUT=0s"}, "shutdown.timeout"},
		{"log level", []string{"WT_LOG_LEVEL=verbose"}, "log.level"},
		{"duration syntax", []string{"WT_SHUTDOWN_TIMEOUT=8"}, "WT_SHUTDOWN_TIMEOUT"},
		{"boolean syntax", []string{"WT_DEV_SELF_SIGNED_TLS=maybe"}, "WT_DEV_SELF_SIGNED_TLS"},
		{"number syntax", []string{"WT_TRACING_SAMPLE_RATIO=half"}, "WT_TRACING_SAMPLE_RATIO"},
		{"sample ratio", []string{"WT_TRACING_SAMPLE_RATIO=1.5"}, "tracing.sample_ratio"},
		{"OTLP over gRPC", []string{"WT_TRACING_OTLP_ENDPOINT=grpc://collector:4317"}, "tracing.otlp.endpoint"},
		{"OTLP without host", []string{"WT_TRACING_OTLP_ENDPOINT=https:///v1"}, "tracing.otlp.endpoint"},
		{"OTLP with a query", []string{"WT_TRACING_OTLP_ENDPOINT=https://collector:4318/?tenant=a"}, "tracing.otlp.endpoint"},
		{"OTLP with an empty query", []string{"WT_TRACING_OTLP_ENDPOINT=https://collector:4318/?"}, "tracing.otlp.endpoint"},
		{"OTLP with an empty fragment", []string{"WT_AUDIT_EXPORT_OTLP_ENDPOINT=https://collector:4318/#"}, "audit.export.otlp.endpoint"},
		{"CA file without https", []string{"WT_TRACING_OTLP_ENDPOINT=http://collector:4318", "WT_TRACING_OTLP_CA_FILE=/ca.pem"}, "tracing.otlp.ca_file"},
		{"database scheme", []string{"WT_DATABASE_URL=mysql://app@db/whitetower"}, "database.url"},
		{"database key-value string", []string{"WT_DATABASE_URL=host=db user=app"}, "database.url"},
		{"password in the database URL", []string{"WT_DATABASE_URL=postgres://app:secret@db/whitetower"}, "database.url"},
		{"password parameter", []string{"WT_DATABASE_MIGRATION_URL=postgres://owner@db/whitetower?password=secret"}, "database.migration.url"},
		{"TLS key password parameter", []string{"WT_DATABASE_MIGRATION_URL=postgres://owner@db/whitetower?sslpassword=secret"}, "database.migration.url"},
		{"no connections", []string{"WT_DATABASE_MAX_CONNECTIONS=0"}, "database.max_connections"},
		{"origin with a space", []string{"WT_AUDIT_ORIGIN=white tower/audit"}, "audit.origin"},
		{"origin with a plus sign", []string{"WT_AUDIT_ORIGIN=whitetower+audit"}, "audit.origin"},
		{"checkpoints too rare", []string{"WT_AUDIT_CHECKPOINT_INTERVAL=2m"}, "audit.checkpoint_interval"},
		{"checkpoints too frequent", []string{"WT_AUDIT_CHECKPOINT_INTERVAL=100ms"}, "audit.checkpoint_interval"},
		{"retention negative", []string{"WT_AUDIT_RETENTION_DAYS=-5"}, "audit.retention.days"},
		{"retention too short without override", []string{"WT_AUDIT_RETENTION_DAYS=90"}, "audit.retention.days"},
		{"discovery URL without an issuer", []string{"WT_AUTH_OIDC_DISCOVERY_URL=http://keycloak:8080/realms/whitetower"}, "auth.oidc.discovery_url"},
		{"discovery URL over FTP", oidcWithDiscovery("http://127.0.0.1:8180/realms/whitetower", "ftp://keycloak:8080/realms/whitetower"), "auth.oidc.discovery_url"},
		{"discovery URL without host", oidcWithDiscovery("http://127.0.0.1:8180/realms/whitetower", "http:///realms/whitetower"), "auth.oidc.discovery_url"},
		{"discovery URL with a user", oidcWithDiscovery("http://127.0.0.1:8180/realms/whitetower", "http://admin@keycloak:8080/realms/whitetower"), "auth.oidc.discovery_url"},
		{"discovery URL with a query", oidcWithDiscovery("http://127.0.0.1:8180/realms/whitetower", "http://keycloak:8080/realms/whitetower?tenant=a"), "auth.oidc.discovery_url"},
		{"discovery URL with a fragment", oidcWithDiscovery("http://127.0.0.1:8180/realms/whitetower", "http://keycloak:8080/realms/whitetower#a"), "auth.oidc.discovery_url"},
		{"discovery URL with an empty query", oidcWithDiscovery("http://127.0.0.1:8180/realms/whitetower", "http://keycloak:8080/realms/whitetower?"), "auth.oidc.discovery_url"},
		{"discovery URL with an empty fragment", oidcWithDiscovery("http://127.0.0.1:8180/realms/whitetower", "http://keycloak:8080/realms/whitetower#"), "auth.oidc.discovery_url"},
		{"plain discovery URL for an https issuer", oidcWithDiscovery("https://idp.example.test/realms/whitetower", "http://keycloak:8080/realms/whitetower"), "auth.oidc.discovery_url"},
		{"discovery URL that is the issuer", oidcWithDiscovery("http://127.0.0.1:8180/realms/whitetower", "http://127.0.0.1:8180/realms/whitetower/"), "auth.oidc.discovery_url"},
		{"discovery document instead of its base URL", oidcWithDiscovery("http://127.0.0.1:8180/realms/whitetower", "http://keycloak:8080/realms/whitetower/.well-known/openid-configuration"), "auth.oidc.discovery_url"},
		{"relative redirect URL", []string{"WT_AUTH_OIDC_ISSUER=http://127.0.0.1:8180/realms/whitetower", "WT_AUTH_OIDC_CLIENT_ID=whitetower-console", "WT_AUTH_OIDC_REDIRECT_URL=/auth/callback"}, "auth.oidc.redirect_url: want an absolute URL"},
		{"OIDC CA file without an issuer", []string{"WT_AUTH_OIDC_CA_FILE=/ca.pem"}, "auth.oidc.ca_file"},
		{"plain token issuer", []string{"WT_MACHINE_IDENTITY_ISSUER=http://127.0.0.1:9443"}, "machine_identity.issuer: want an https URL"},
		{"token issuer without host", []string{"WT_MACHINE_IDENTITY_ISSUER=https:///"}, "machine_identity.issuer: want an https URL"},
		{"relative token issuer", []string{"WT_MACHINE_IDENTITY_ISSUER=whitetower-machine.example.org"}, "machine_identity.issuer: want an https URL"},
		{"token issuer with a path", []string{"WT_MACHINE_IDENTITY_ISSUER=https://whitetower.example.org/machine"}, "machine_identity.issuer: want a host and an optional port only"},
		{"token issuer with a slash", []string{"WT_MACHINE_IDENTITY_ISSUER=https://whitetower.example.org/"}, "machine_identity.issuer: want a host and an optional port only"},
		{"token issuer with an empty query", []string{"WT_MACHINE_IDENTITY_ISSUER=https://whitetower.example.org?"}, "machine_identity.issuer: want a host and an optional port only"},
		{"token issuer with a fragment", []string{"WT_MACHINE_IDENTITY_ISSUER=https://whitetower.example.org#a"}, "machine_identity.issuer: want a host and an optional port only"},
		{"token issuer with a user", []string{"WT_MACHINE_IDENTITY_ISSUER=https://admin@whitetower.example.org"}, "machine_identity.issuer: the URL holds credentials"},
		{"token issuer with an empty port", []string{"WT_MACHINE_IDENTITY_ISSUER=https://whitetower.example.org:"}, "machine_identity.issuer: the URL has no valid port"},
		{"token issuer with port 0", []string{"WT_MACHINE_IDENTITY_ISSUER=https://whitetower.example.org:0"}, "machine_identity.issuer: the URL has no valid port"},
		{"long token issuer", []string{"WT_MACHINE_IDENTITY_ISSUER=https://" + strings.Repeat("a", 250) + ".org"}, "machine_identity.issuer: not a valid URL of at most 255 characters"},
		{"trust domain in upper case", []string{"WT_MACHINE_IDENTITY_TRUST_DOMAIN=WhiteTower.example.org"}, "machine_identity.trust_domain"},
		{"trust domain with a scheme", []string{"WT_MACHINE_IDENTITY_TRUST_DOMAIN=spiffe://whitetower.example.org"}, "machine_identity.trust_domain"},
		{"trust domain with a port", []string{"WT_MACHINE_IDENTITY_TRUST_DOMAIN=whitetower.example.org:443"}, "machine_identity.trust_domain"},
		{"trust domain with a path", []string{"WT_MACHINE_IDENTITY_TRUST_DOMAIN=whitetower.example.org/agents"}, "machine_identity.trust_domain"},
		{"long trust domain", []string{"WT_MACHINE_IDENTITY_TRUST_DOMAIN=" + strings.Repeat("a", 256)}, "machine_identity.trust_domain"},
		{"token lifetime too short", []string{"WT_MACHINE_IDENTITY_TOKEN_LIFETIME=59s"}, "machine_identity.token_lifetime"},
		{"token lifetime too long", []string{"WT_MACHINE_IDENTITY_TOKEN_LIFETIME=16m"}, "machine_identity.token_lifetime"},
		{"no token rate", []string{"WT_MACHINE_IDENTITY_TOKEN_RATE_LIMIT=0"}, "machine_identity.token_rate_limit"},
		{"token rate too high", []string{"WT_MACHINE_IDENTITY_TOKEN_RATE_LIMIT=10001"}, "machine_identity.token_rate_limit"},
		{"no token burst", []string{"WT_MACHINE_IDENTITY_TOKEN_RATE_BURST=0"}, "machine_identity.token_rate_burst"},
		{"token burst too high", []string{"WT_MACHINE_IDENTITY_TOKEN_RATE_BURST=100001"}, "machine_identity.token_rate_burst"},
		{"no client token rate", []string{"WT_MACHINE_IDENTITY_TOKEN_CLIENT_RATE_LIMIT=0"}, "machine_identity.token_client_rate_limit"},
		{"client token rate too high", []string{"WT_MACHINE_IDENTITY_TOKEN_CLIENT_RATE_LIMIT=1001"}, "machine_identity.token_client_rate_limit"},
		{"no client token burst", []string{"WT_MACHINE_IDENTITY_TOKEN_CLIENT_RATE_BURST=0"}, "machine_identity.token_client_rate_burst"},
		{"client token burst too high", []string{"WT_MACHINE_IDENTITY_TOKEN_CLIENT_RATE_BURST=100001"}, "machine_identity.token_client_rate_burst"},
		{"OIDC CA file with a plain issuer", []string{
			"WT_AUTH_OIDC_ISSUER=http://127.0.0.1:8180/realms/whitetower", "WT_AUTH_OIDC_CLIENT_ID=whitetower-console",
			"WT_AUTH_OIDC_REDIRECT_URL=https://127.0.0.1:8443/auth/callback", "WT_AUTH_OIDC_CA_FILE=/ca.pem",
		}, "auth.oidc.ca_file"},
		{"OIDC CA file with a plain discovery URL", append(oidcWithDiscovery("http://127.0.0.1:8180/realms/whitetower", "http://keycloak:8080/realms/whitetower"),
			"WT_AUTH_OIDC_CA_FILE=/ca.pem"), "auth.oidc.ca_file"},
		{"OIDC CA file with a plain discovery URL for an https issuer", append(oidcWithDiscovery("https://idp.example.test/realms/whitetower", "http://keycloak:8080/realms/whitetower"),
			"WT_AUTH_OIDC_CA_FILE=/ca.pem"), "auth.oidc.ca_file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load("", append([]string{"WT_DEV_SELF_SIGNED_TLS=true"}, tt.environ...))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %v, want it to name %s", err, tt.want)
			}
		})
	}
}

// The issuer of the access tokens is the machine listener's https origin.
func TestATokenIssuerIsAnHTTPSOrigin(t *testing.T) {
	for _, issuer := range []string{"https://whitetower-machine.example.org", "https://127.0.0.1:9443", "https://[::1]:9443"} {
		cfg, err := Load("", []string{"WT_MACHINE_IDENTITY_ISSUER=" + issuer})
		if err != nil {
			t.Fatalf("issuer %s: %v", issuer, err)
		}
		if cfg.MachineIdentity.Issuer != issuer {
			t.Errorf("issuer %q, want %q", cfg.MachineIdentity.Issuer, issuer)
		}
	}
}

// A trust domain names identities in SPIFFE's form, and an access token
// lives from one to 15 minutes, 5 by default.
func TestTheTrustDomainAndTheTokenLifetimeAreAccepted(t *testing.T) {
	for _, domain := range []string{"whitetower.example.org", "prod_eu-1", "a", strings.Repeat("a", 255)} {
		cfg, err := Load("", []string{"WT_MACHINE_IDENTITY_TRUST_DOMAIN=" + domain})
		if err != nil {
			t.Fatalf("trust domain %s: %v", domain, err)
		}
		if cfg.MachineIdentity.TrustDomain != domain {
			t.Errorf("trust domain %q, want %q", cfg.MachineIdentity.TrustDomain, domain)
		}
	}
	if got := Defaults().MachineIdentity.TokenLifetime; got != 5*time.Minute {
		t.Errorf("the default token lifetime is %s, want 5m", got)
	}
	for _, lifetime := range []string{"1m", "15m"} {
		if _, err := Load("", []string{"WT_MACHINE_IDENTITY_TOKEN_LIFETIME=" + lifetime}); err != nil {
			t.Errorf("token lifetime %s: %v", lifetime, err)
		}
	}
}

// oidcWithDiscovery returns the variables of an OIDC login whose identity
// provider the server reaches at discovery, and browsers at issuer.
func oidcWithDiscovery(issuer, discovery string) []string {
	return []string{
		"WT_AUTH_OIDC_ISSUER=" + issuer,
		"WT_AUTH_OIDC_DISCOVERY_URL=" + discovery,
		"WT_AUTH_OIDC_CLIENT_ID=whitetower-console",
		"WT_AUTH_OIDC_REDIRECT_URL=https://127.0.0.1:8443/auth/callback",
	}
}

// A core in a container reaches the identity provider through the container
// network, at another address than the issuer that browsers use.
func TestTheDiscoveryURLIsABackChannelOfTheIssuer(t *testing.T) {
	for _, tt := range []struct{ issuer, discovery string }{
		{"http://127.0.0.1:8180/realms/whitetower", "http://keycloak:8080/realms/whitetower"},
		{"http://127.0.0.1:8180/realms/whitetower", "https://keycloak:8443/realms/whitetower"},
		{"https://idp.example.test/realms/whitetower", "https://keycloak.internal:8443/realms/whitetower"},
	} {
		cfg, err := Load("", append([]string{"WT_DEV_SELF_SIGNED_TLS=true"}, oidcWithDiscovery(tt.issuer, tt.discovery)...))
		if err != nil {
			t.Fatalf("issuer %s, discovery URL %s: %v", tt.issuer, tt.discovery, err)
		}
		if cfg.Auth.OIDC.DiscoveryURL != tt.discovery {
			t.Errorf("discovery URL %q, want %q", cfg.Auth.OIDC.DiscoveryURL, tt.discovery)
		}
	}
}

// The CA file is for the back channel, which is the discovery URL when there
// is one, and the issuer otherwise: it goes with an https back channel only.
func TestTheOIDCCAFileIsForAnHTTPSBackChannel(t *testing.T) {
	for _, tt := range []struct{ issuer, discovery string }{
		{"https://idp.example.test/realms/whitetower", ""},
		{"http://127.0.0.1:8180/realms/whitetower", "https://keycloak:8443/realms/whitetower"},
		{"https://idp.example.test/realms/whitetower", "https://keycloak.internal:8443/realms/whitetower"},
	} {
		environ := append(oidcWithDiscovery(tt.issuer, tt.discovery), "WT_DEV_SELF_SIGNED_TLS=true", "WT_AUTH_OIDC_CA_FILE=/ca.pem")
		cfg, err := Load("", environ)
		if err != nil {
			t.Fatalf("issuer %s, discovery URL %q: %v", tt.issuer, tt.discovery, err)
		}
		if cfg.Auth.OIDC.CAFile != "/ca.pem" {
			t.Errorf("CA file %q, want /ca.pem", cfg.Auth.OIDC.CAFile)
		}
	}
}

// Browsers sign in at the issuer, and the server takes its signing keys from
// it: over plain HTTP, only in development, which a release build refuses.
func TestAPlainHTTPIssuerNeedsTheDevelopmentSetting(t *testing.T) {
	oidc := func(issuer string) []string {
		return []string{
			"WT_AUTH_OIDC_ISSUER=" + issuer,
			"WT_AUTH_OIDC_CLIENT_ID=whitetower-console",
			"WT_AUTH_OIDC_REDIRECT_URL=https://127.0.0.1:8443/auth/callback",
		}
	}
	for _, tt := range []struct {
		name    string
		environ []string
		refused bool
	}{
		{"http", oidc("http://idp.internal/realms/whitetower"), true},
		{"http in capitals", oidc("HTTP://idp.internal/realms/whitetower"), true},
		{"http with an https discovery URL", append(oidc("http://idp.internal/realms/whitetower"),
			"WT_AUTH_OIDC_DISCOVERY_URL=https://keycloak.internal:8443/realms/whitetower"), true},
		{"http in development", append(oidc("http://127.0.0.1:8180/realms/whitetower"), "WT_DEV_SELF_SIGNED_TLS=true"), false},
		{"https", oidc("https://idp.example.test/realms/whitetower"), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load("", tt.environ)
			switch {
			case tt.refused && (err == nil || !strings.Contains(err.Error(), "auth.oidc.issuer: want https, unless dev.self_signed_tls is set")):
				t.Fatalf("error %v, want auth.oidc.issuer refused", err)
			case !tt.refused && err != nil:
				t.Fatalf("refused: %v", err)
			}
		})
	}
}

func TestRetentionAllowShort(t *testing.T) {
	cfg, err := Load("", []string{
		"WT_DEV_SELF_SIGNED_TLS=true",
		"WT_AUDIT_RETENTION_DAYS=30",
		"WT_AUDIT_RETENTION_ALLOW_SHORT=true",
	})
	if err != nil {
		t.Fatalf("unexpected error with allow_short: %v", err)
	}
	if cfg.Audit.Retention.Days != 30 || !cfg.Audit.Retention.AllowShort {
		t.Fatalf("unexpected retention settings: %+v", cfg.Audit.Retention)
	}
}

// A credential in the endpoint must not reach the error, which is printed and
// may be logged.
func TestEndpointErrorsDoNotRepeatTheURL(t *testing.T) {
	for _, endpoint := range []string{
		"https://user:canary-5e3f@collector:4318",
		"https://collector:4318/?api_key=canary-5e3f",
		"https://collector:4318/%zzcanary-5e3f",
	} {
		_, err := Load("", []string{"WT_DEV_SELF_SIGNED_TLS=true", "WT_TRACING_OTLP_ENDPOINT=" + endpoint})
		if err == nil || !strings.Contains(err.Error(), "tracing.otlp.endpoint") {
			t.Fatalf("%s: error %v, want it to name tracing.otlp.endpoint", endpoint, err)
		}
		if strings.Contains(err.Error(), "canary-5e3f") {
			t.Fatalf("the error repeats the endpoint: %v", err)
		}
	}
}

// The same holds for the discovery URL, the back channel to the identity
// provider, and for the issuer that its errors compare it with.
func TestDiscoveryURLErrorsDoNotRepeatTheURL(t *testing.T) {
	for _, tt := range []struct{ issuer, discovery string }{
		{"http://127.0.0.1:8180/realms/whitetower", "http://user:canary-5e3f@keycloak:8080/realms/whitetower"},
		{"http://127.0.0.1:8180/realms/whitetower", "http://keycloak:8080/realms/whitetower?k=canary-5e3f"},
		{"http://127.0.0.1:8180/realms/whitetower", "http://keycloak:8080/%zzcanary-5e3f"},
		{"https://idp.example.test/realms/canary-5e3f", "http://keycloak:8080/realms/canary-5e3f"},
		{"http://127.0.0.1:8180/realms/canary-5e3f", "http://127.0.0.1:8180/realms/canary-5e3f/"},
	} {
		_, err := Load("", append([]string{"WT_DEV_SELF_SIGNED_TLS=true"}, oidcWithDiscovery(tt.issuer, tt.discovery)...))
		if err == nil || !strings.Contains(err.Error(), "auth.oidc.discovery_url") {
			t.Fatalf("%s: error %v, want it to name auth.oidc.discovery_url", tt.discovery, err)
		}
		if strings.Contains(err.Error(), "canary-5e3f") {
			t.Fatalf("the error repeats a URL: %v", err)
		}
	}
}

// The same holds for the database URLs, which name roles with privileges.
func TestDatabaseURLErrorsDoNotRepeatTheURL(t *testing.T) {
	for _, env := range []string{
		"WT_DATABASE_URL=postgres://app:canary-5e3f@db/whitetower",
		"WT_DATABASE_URL=postgres://app@db/whitetower?password=canary-5e3f",
		"WT_DATABASE_MIGRATION_URL=postgres://owner@db/whitetower?sslpassword=canary-5e3f",
		"WT_DATABASE_MIGRATION_URL=postgres://owner:canary-5e3f@db/%zz",
	} {
		_, err := Load("", []string{"WT_DEV_SELF_SIGNED_TLS=true", env})
		if err == nil || !strings.Contains(err.Error(), "database.") {
			t.Fatalf("%s: error %v, want it to name the setting", env, err)
		}
		if strings.Contains(err.Error(), "canary-5e3f") {
			t.Fatalf("the error repeats the URL: %v", err)
		}
	}
}

func TestYAMLRoundTrip(t *testing.T) {
	data, err := Defaults().YAML()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "sample_ratio: 1\n") {
		t.Errorf("a whole number must print plainly:\n%s", data)
	}

	cfg := Defaults()
	cfg.Listeners.Console.CertFile = "/etc/whitetower/console.crt"
	cfg.Tracing.SampleRatio = 0.25
	cfg.Tracing.OTLP.Endpoint = "https://otel-collector:4318"
	cfg.Dev.SelfSignedTLS = true
	data, err = cfg.YAML()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"timeout: 8s", "sample_ratio: 0.25"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("missing %q:\n%s", want, data)
		}
	}
	var back Config
	if err := decodeYAML(data, &back); err != nil {
		t.Fatalf("the printed configuration does not load back: %v\n%s", err, data)
	}
	if !reflect.DeepEqual(back, cfg) {
		t.Fatalf("round trip changed the configuration:\n got %+v\nwant %+v", back, cfg)
	}
}

func TestEverySettingHasAnEnvironmentVariable(t *testing.T) {
	cfg := Defaults()
	seen := map[string]string{}
	for _, s := range settings(reflect.ValueOf(&cfg).Elem(), nil) {
		if other, ok := seen[s.Env]; ok {
			t.Errorf("%s and %s share the variable %s", s.Key(), other, s.Env)
		}
		seen[s.Env] = s.Key()
		if err := setFromString(s.Value, zeroText(s.Value)); err != nil {
			t.Errorf("%s cannot be set from the environment: %v", s.Key(), err)
		}
	}
}

// zeroText returns a valid textual value for a setting's type.
func zeroText(v reflect.Value) string {
	switch {
	case v.Type() == durationType:
		return "1s"
	case v.Kind() == reflect.Bool:
		return "false"
	case v.Kind() == reflect.Int || v.Kind() == reflect.Int64:
		return "0"
	case v.Kind() == reflect.Float64:
		return "0.5"
	default:
		return "text"
	}
}
