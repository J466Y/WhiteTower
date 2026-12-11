// Command whitetower runs the White Tower governance core.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel"

	"github.com/J466Y/WhiteTower/api/events"
	"github.com/J466Y/WhiteTower/internal/agentid"
	"github.com/J466Y/WhiteTower/internal/api/moduleapi"
	"github.com/J466Y/WhiteTower/internal/api/oauth"
	"github.com/J466Y/WhiteTower/internal/api/rest"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/authn"
	"github.com/J466Y/WhiteTower/internal/authz"
	"github.com/J466Y/WhiteTower/internal/catalog"
	"github.com/J466Y/WhiteTower/internal/govstate"
	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/modules"
	"github.com/J466Y/WhiteTower/internal/platform/clock"
	"github.com/J466Y/WhiteTower/internal/platform/config"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/health"
	"github.com/J466Y/WhiteTower/internal/platform/jobs"
	"github.com/J466Y/WhiteTower/internal/platform/keys"
	"github.com/J466Y/WhiteTower/internal/platform/logging"
	"github.com/J466Y/WhiteTower/internal/platform/metrics"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
	"github.com/J466Y/WhiteTower/internal/platform/ratelimit"
	"github.com/J466Y/WhiteTower/internal/platform/tracing"
	"github.com/J466Y/WhiteTower/internal/server"
	"github.com/J466Y/WhiteTower/internal/version"
	"github.com/J466Y/WhiteTower/internal/webui"
)

func main() {
	os.Exit(run(os.Args[1:], os.Environ(), os.Stdout, os.Stderr))
}

// usageError marks mistakes on the command line, which exit with status 2.
type usageError struct{ error }

func run(args, environ []string, stdout, stderr io.Writer) int {
	root := newRootCommand(environ, stdout)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	err := root.Execute()
	if err == nil {
		return 0
	}
	_, _ = fmt.Fprintln(stderr, "whitetower:", err)
	if errors.As(err, &usageError{}) {
		return 2
	}
	return 1
}

func newRootCommand(environ []string, stdout io.Writer) *cobra.Command {
	v := version.Get()
	root := &cobra.Command{
		Use:           "whitetower",
		Short:         "The White Tower governance core",
		Version:       fmt.Sprintf("%s (commit %s)", v.Version, v.Commit),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetVersionTemplate("whitetower {{.Version}}\n")
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageError{err} })

	var configPath string
	root.PersistentFlags().StringVar(&configPath, "config", lookup(environ, "WT_CONFIG"),
		"YAML configuration file; environment variables prefixed WT_ override it (env WT_CONFIG)")
	load := func() (config.Config, error) { return config.Load(configPath, environ) }

	root.AddCommand(
		newServeCommand(load, stdout),
		newMigrateCommand(load, stdout),
		newConfigCommand(load),
		newHealthcheckCommand(load),
		newBreakglassCommand(load, stdout),
		newKeysCommand(load),
		&cobra.Command{
			Use:   "version",
			Short: "Print the version",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "whitetower %s (commit %s)\n", v.Version, v.Commit)
				return err
			},
		},
	)
	return root
}

func newServeCommand(load func() (config.Config, error), stdout io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Run the server until it receives SIGTERM or an interrupt",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			if err := cfg.CheckServe(); err != nil {
				return fmt.Errorf("invalid configuration:\n%w", err)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return serve(ctx, cfg, stdout)
		},
	}
}

func newMigrateCommand(load func() (config.Config, error), stdout io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "migrate",
		Short: "Apply the pending database migrations as the migration role, then exit",
		Long: "Apply the pending database migrations as the migration role (database.migration.*), then exit. " +
			"It runs before the server: as an init container on Kubernetes, as a one-off service in Compose. " +
			"Concurrent runs take turns on an advisory lock. The server never reads the migration role's settings.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			if err := cfg.CheckMigrate(); err != nil {
				return fmt.Errorf("invalid configuration:\n%w", err)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return db.Migrate(ctx, cfg.Database.Migration, logging.New(stdout, cfg.Log.Level))
		},
	}
}

// serve runs the server until ctx ends. Every dependency is made here and
// handed to what uses it.
func serve(ctx context.Context, cfg config.Config, stdout io.Writer) error {
	logger := logging.New(stdout, cfg.Log.Level)
	v := version.Get()
	logger.Info("starting whitetower", "version", v.Version, "commit", v.Commit, "console_embedded", webui.Embedded)
	if cfg.Dev.SelfSignedTLS {
		logger.Warn("DEVELOPMENT MODE: the HTTPS listeners serve a self-signed certificate made at startup. Never use this setting in production.")
	}

	// OpenTelemetry reports its own errors through a global handler.
	otel.SetErrorHandler(tracing.ErrorHandler(logger))
	traces, err := tracing.New(cfg.Tracing, v)
	if err != nil {
		return err
	}
	if cfg.Tracing.OTLP.Endpoint != "" {
		logger.Info("exporting traces", "endpoint", cfg.Tracing.OTLP.Endpoint, "sample_ratio", cfg.Tracing.SampleRatio)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), traceFlushTimeout)
		defer cancel()
		if err := traces.Shutdown(ctx); err != nil {
			logger.Warn("sending the last spans", "error", err.Error())
		}
	}()

	// The runtime role only: the migration role's settings stay unread
	// (threat model, DC-3).
	database, err := db.Open(cfg.Database)
	if err != nil {
		return err
	}
	defer database.Close()
	if err := checkSchemaAtStart(ctx, database, logger); err != nil {
		return err
	}

	eventCatalog, err := audit.LoadCatalog(events.Files)
	if err != nil {
		return err
	}
	writer := audit.NewWriter(eventCatalog, clock.System)

	// The sessions, and the tokens of the CLI's exchange, record the sign-in
	// configuration that the OIDC service creates them with, below, and the
	// stores refuse those of another configuration, as after a change and a
	// restart (ST-14).
	signIn := signInConfiguration(cfg.Auth.OIDC)
	sessionStore := authn.NewSessionStore(database, clock.System, writer, authn.SessionOptions{
		IdleTimeout:         cfg.Auth.Session.IdleTimeout,
		AbsoluteLifetime:    cfg.Auth.Session.AbsoluteLifetime,
		SignInConfiguration: signIn,
	})
	authorizer := authz.NewAuthorizer()
	tokenStore := authn.NewTokenStore(database, clock.System, writer, authorizer, signIn)
	principalStore := authn.NewPrincipalStore(database, clock.System, writer, sessionStore, tokenStore)
	authenticator := authn.NewAuthenticator(sessionStore, principalStore, tokenStore, cfg.Auth.OIDC.RoleMapping)

	registry := metrics.NewRegistry(v)
	// Every way of signing in counts its sign-ins in the same metric.
	signIns := metrics.NewSignIns(registry)

	var oidcSvc *authn.OIDCService
	// The public API exchanges ID tokens only when OIDC is on. A nil
	// *authn.OIDCService would make a TokenExchanger that is not nil, which
	// the API would call.
	var exchanger rest.TokenExchanger
	if cfg.Auth.OIDC.Issuer != "" {
		// Only the local configuration stops the start: the service reaches
		// the identity provider in the background, while the listeners serve
		// break-glass (KIL-08, HUM-06).
		clientSecret, err := os.ReadFile(cfg.Auth.OIDC.ClientSecretFile)
		if err != nil {
			return fmt.Errorf("auth.oidc.client_secret_file: %w", err)
		}
		stateKey, err := readStateKey(cfg.Auth.OIDC.StateKeyFile)
		if err != nil {
			return fmt.Errorf("auth.oidc.state_key_file: %w", err)
		}
		oidcSvc, err = authn.NewOIDCService(authn.OIDCOptions{
			Issuer:            cfg.Auth.OIDC.Issuer,
			DiscoveryURL:      cfg.Auth.OIDC.DiscoveryURL,
			CAFile:            cfg.Auth.OIDC.CAFile,
			ClientID:          cfg.Auth.OIDC.ClientID,
			CLIClientID:       cfg.Auth.OIDC.CLIClientID,
			ClientSecret:      strings.TrimSpace(string(clientSecret)),
			StateKey:          stateKey,
			RedirectURL:       cfg.Auth.OIDC.RedirectURL,
			Scopes:            cfg.Auth.OIDC.Scopes,
			GroupsClaim:       cfg.Auth.OIDC.GroupsClaim,
			ExternalIDClaim:   cfg.Auth.OIDC.ExternalIDClaim,
			RoleMapping:       cfg.Auth.OIDC.RoleMapping,
			AllowedAlgorithms: cfg.Auth.OIDC.AllowedAlgorithms,
			Logger:            logger,
			Limiter:           ratelimit.New(cfg.API.RateLimit, cfg.API.RateBurst),
			Metrics:           metrics.NewOIDC(registry),
			SignIns:           signIns,
			Tokens:            tokenStore,
		}, principalStore, sessionStore)
		if err != nil {
			return fmt.Errorf("oidc service: %w", err)
		}
		exchanger = oidcSvc
	}

	var breakglassSvc *authn.BreakglassService
	if cfg.Auth.Breakglass.Enabled {
		breakglassSvc = authn.NewBreakglassService(authn.BreakglassOptions{
			Enabled:            cfg.Auth.Breakglass.Enabled,
			CredentialHashFile: cfg.Auth.Breakglass.CredentialHashFile,
			Clock:              clock.System,
			Logger:             logger,
			SignIns:            signIns,
		}, database, sessionStore, writer)
	}

	authMux := http.NewServeMux()
	if oidcSvc != nil {
		authMux.Handle("/auth/login", oidcSvc)
		authMux.Handle("/auth/callback", oidcSvc)
	}
	if breakglassSvc != nil {
		authMux.Handle("/auth/breakglass", breakglassSvc)
	}
	var authHandler http.Handler
	if oidcSvc != nil || breakglassSvc != nil {
		// Both ways of signing in make sessions, which a browser ends here
		// before they expire, a break-glass session included (ST-14).
		logout := authn.LogoutOptions{Logger: logger}
		if oidcSvc != nil {
			logout.EndSession = oidcSvc.EndSessionURL
		}
		authMux.Handle("/auth/logout", authn.NewLogoutService(sessionStore, logout))
		authHandler = authMux
	}

	// The console mounts SCIM only when it is on. A nil *authn.SCIMService
	// would make a handler that is not nil, which the console would call.
	var scimHandler http.Handler
	if cfg.Auth.SCIM.Enabled {
		scimSvc, err := authn.NewSCIMService(authn.SCIMOptions{
			Enabled:   cfg.Auth.SCIM.Enabled,
			TokenFile: cfg.Auth.SCIM.TokenFile,
			Logger:    logger,
		}, principalStore)
		if err != nil {
			return fmt.Errorf("initializing SCIM service: %w", err)
		}
		scimHandler = scimSvc
	}

	httpMetrics := metrics.NewHTTP(registry)
	observer := server.NewObserver(logger, httpMetrics, traces.TracerProvider())
	auditLog := audit.NewLog(database).WithWriter(writer)

	// The notifications across replicas, which the domain plans publish and
	// subscribe to. The bus stops before the database closes.
	bus := notify.NewPostgres(notify.PostgresOptions{DB: database, Logger: logger, Metrics: metrics.NewNotify(registry)})
	// Every domain that writes the governance state takes its versions from
	// the version counter, through the same Versions, which announces each
	// change on the bus once it commits.
	versions := govstate.NewVersions(bus, logger)
	// When each agent last used its enabled tooling, which reviews read for
	// their candidates to disable, and the job that keeps it from the audit
	// log.
	usage := catalog.NewUsage(catalog.UsageOptions{DB: database, Clock: clock.System, Logger: logger})
	// Retiring an agent, or revoking a module, revokes every credential it
	// has (T14, MAN-4), and tells every replica once it commits.
	retirement := agentid.NewRetirement(writer, bus, logger)
	inv := inventory.New(inventory.Options{
		DB:          database,
		Clock:       clock.System,
		Writer:      writer,
		Authorizer:  authorizer,
		Versions:    versions,
		RoleMapping: cfg.Auth.OIDC.RoleMapping,
		// Until plan P1-06 brings policies, no agent has an active
		// agent-specific policy, so none becomes active (POL-04).
		Policies: inventory.NoAgentPolicies{},
		// Until plan P1-08 brings selector halts, none is active for a
		// write of an agent's governance state to add.
		SelectorHalts: inventory.NoSelectorHalts{},
		// A review lists the enabled tooling unused for
		// lifecycle.review_unused_tooling_days as candidates to disable.
		Tooling: usage,
		// Until plan P1-08 brings halts and drills, none covers an agent, so
		// no agent reaches coverage C3.
		HaltCoverage: inventory.NoHaltCoverage{},
		// Retiring an agent revokes every credential it has (T14).
		Credentials: retirement,
	})
	// The catalog of MCP servers, tools and models. The tooling reports that
	// fill it arrive through the module API once plan P1-07 wires them. No
	// policy reads declared arguments until plan P1-06 implements
	// catalog.Policies. The inventory tells the catalog who owns an agent and
	// who has a part in it, and a job applies the deployment's redaction
	// rules again whenever they change.
	cat := catalog.New(catalog.Options{
		DB: database, Clock: clock.System, Writer: writer, Policies: catalog.NoPolicies{}, Authorizer: authorizer,
		Agents: inv, Logger: logger,
	})

	// The credentials of agents, which the inventory tells the owners of,
	// and of approved modules.
	creds := agentid.New(agentid.Options{
		DB: database, Clock: clock.System, Writer: writer, Authorizer: authorizer, Agents: inv, Bus: bus, Logger: logger,
	})
	// The modules and their manifests, whose events the catalog's emitters
	// bind (MAN-6).
	mods, err := modules.New(modules.Options{
		DB: database, Clock: clock.System, Writer: writer, Authorizer: authorizer, Catalog: eventCatalog,
		Credentials: retirement,
	})
	if err != nil {
		return err
	}
	// The keys that sign access tokens: each replica reads their private
	// halves from its key directory, and their rotation state from the
	// database, which a leader job keeps, and serves their JWKS from memory.
	// A missing key never stops the start: the replica answers 503 for its
	// keys and alerts, while the console that issues halts serves.
	keySet := agentid.NewKeySet(agentid.KeySetOptions{
		DB: database, Clock: clock.System, Dir: cfg.MachineIdentity.TokenKeyDir, Logger: logger,
		Metrics: metrics.NewTokenKeys(registry),
	})
	unsubscribeKeys, err := bus.Subscribe(agentid.KeysChannel, keySet)
	if err != nil {
		return err
	}
	defer unsubscribeKeys()
	// The key set also keeps the credentials revoked recently, whose live
	// tokens the module API refuses.
	unsubscribeRevocations, err := bus.Subscribe(agentid.CredentialsChannel, keySet)
	if err != nil {
		return err
	}
	defer unsubscribeRevocations()
	tokenKeys := agentid.NewTokenKeys(agentid.TokenKeysOptions{DB: database, Clock: clock.System, Writer: writer, Bus: bus, Logger: logger})
	// The token endpoint issues access tokens for the module API, the only
	// resource of the MVP, and the module API verifies them from the key
	// set's memory.
	tokens, err := agentid.NewTokens(agentid.TokensOptions{
		DB: database, Clock: clock.System, Writer: writer, Keys: keySet, Issuer: cfg.MachineIdentity.Issuer,
		TrustDomain: cfg.MachineIdentity.TrustDomain, Lifetime: cfg.MachineIdentity.TokenLifetime, Logger: logger,
	})
	if err != nil {
		return err
	}
	tokenEndpoint := oauth.TokenHandler(oauth.TokenOptions{
		Tokens: tokens, Clock: clock.System,
		Addresses: ratelimit.New(cfg.MachineIdentity.TokenRateLimit, cfg.MachineIdentity.TokenRateBurst),
		Clients:   ratelimit.New(cfg.MachineIdentity.TokenClientRateLimit, cfg.MachineIdentity.TokenClientRateBurst),
		// A quarter of the pool at most, so that a flood of token requests
		// leaves the connections that a halt needs (security test ST-29).
		Slots:   max(1, cfg.Database.MaxConnections/4),
		Metrics: metrics.NewTokens(registry), Logger: logger,
	})

	api := rest.Handler(rest.Options{
		Logger:        logger,
		Authenticator: authenticator,
		Authorizer:    authorizer,
		CSRF:          sessionStore,
		Limiter:       ratelimit.New(cfg.API.RateLimit, cfg.API.RateBurst),
		RateLimited:   httpMetrics.RateLimited("console").Inc,
		Tokens:        tokenStore,
		Principals:    principalStore,
		Exchanger:     exchanger,
		Revocation:    authn.NewEmergencyRevocation(sessionStore, logger),
		AuditLog:      auditLog,
		Inventory:     inv,
		Catalog:       cat,
		Credentials:   creds,
		Modules:       mods,
	})
	drain := server.NewDrain()
	ready := health.NewReadiness(logger)
	ready.Add("database", database.Ping)
	ready.Add("schema", database.CheckSchema)
	moduleAPI := moduleapi.Handler(moduleapi.Options{
		Logger: logger,
		Authenticator: moduleapi.Tokens{Verifier: agentid.NewVerifier(agentid.VerifierOptions{
			Keys: keySet, Clock: clock.System, Issuer: cfg.MachineIdentity.Issuer, TrustDomain: cfg.MachineIdentity.TrustDomain,
		})},
		Metrics: metrics.NewRPC(registry),
	})
	srv, err := server.New(cfg, server.Handlers{
		Console:    observer.Wrap("console", server.ConsoleHandler(api, authHandler, oauth.JWKSHandler(keySet), scimHandler)),
		Machine:    observer.Wrap("machine", server.MachineHandler(moduleAPI, oauth.Handler(cfg.MachineIdentity.Issuer, keySet, tokenEndpoint))),
		Operations: server.OperationsHandler(drain, ready, metrics.Handler(registry)),
	}, drain, logger)
	if err != nil {
		return err
	}

	// The background jobs, which the domain plans register. They stop before
	// the database closes.
	replica, _ := os.Hostname()
	runner := jobs.New(jobs.Options{DB: database, Replica: replica, Logger: logger, Metrics: metrics.NewJobs(registry)})
	// The lifecycle guard suspends the agents whose owner left or whose review
	// lapsed, and reminds owners of their reviews; the use of tooling keeps
	// when each enabled entry was last used; the catalog applies the
	// redaction rules again to what it holds when they change; the token
	// keys rotate with the keys of the leader's directory; and the client
	// assertions that expired leave the replay cache.
	for _, job := range []jobs.Job{
		authn.CleanupSessionsJob(sessionStore), inv.GuardJob(logger), usage.Job(), cat.RedactionJob(), tokenKeys.Job(keySet),
		tokens.AssertionsJob(),
	} {
		if err := runner.Add(job); err != nil {
			return err
		}
	}

	// The audit log: every change records its event through the writer, and
	// the sealer appends the events to the Merkle tree and signs checkpoints.
	checkpointKey, err := keys.LoadEd25519(cfg.Audit.CheckpointKeyFile)
	if err != nil {
		return fmt.Errorf("audit.checkpoint_key_file: %w", err)
	}
	auditMetrics := metrics.NewAudit(registry)
	sealer := audit.NewSealer(audit.SealerOptions{
		DB: database, Writer: writer, Key: checkpointKey, Origin: cfg.Audit.Origin,
		Interval: cfg.Audit.CheckpointInterval, Logger: logger, Metrics: auditMetrics,
	})

	var sinks []audit.Sink
	if cfg.Audit.Export.JSONL.Path != "" {
		js, err := audit.NewJSONLSink(
			cfg.Audit.Export.JSONL.Path,
			cfg.Audit.Export.JSONL.MaxSizeMB,
			cfg.Audit.Export.JSONL.MaxBackups,
		)
		if err != nil {
			return fmt.Errorf("audit.export.jsonl: %w", err)
		}
		sinks = append(sinks, js)
	}
	if cfg.Audit.Export.OTLP.Endpoint != "" {
		os, err := audit.NewOTLPSink(audit.OTLPSinkOptions{
			Endpoint: cfg.Audit.Export.OTLP.Endpoint,
			CAFile:   cfg.Audit.Export.OTLP.CAFile,
			Timeout:  cfg.Audit.Export.OTLP.Timeout,
		})
		if err != nil {
			return fmt.Errorf("audit.export.otlp: %w", err)
		}
		sinks = append(sinks, os)
	}
	var pseudonymKey []byte
	if cfg.Audit.Export.Pseudonymize && cfg.Audit.Export.PseudonymKeyFile != "" {
		pseudonymKey, err = os.ReadFile(cfg.Audit.Export.PseudonymKeyFile) //nolint:gosec // G304: the operator chooses the key file
		if err != nil {
			return fmt.Errorf("audit.export.pseudonym_key_file: %w", err)
		}
	}
	exporter := audit.NewExporter(audit.ExporterOptions{
		DB:           database,
		Sinks:        sinks,
		PollInterval: cfg.Audit.Export.PollInterval,
		BatchSize:    cfg.Audit.Export.BatchSize,
		PseudonymKey: pseudonymKey,
		Clock:        clock.System,
		Logger:       logger,
		Metrics:      auditMetrics,
	})
	retentionJob := audit.RetentionJob(audit.RetentionOptions{
		DB:      database,
		Writer:  writer,
		Days:    cfg.Audit.Retention.Days,
		Clock:   clock.System,
		Logger:  logger,
		Metrics: auditMetrics,
	})

	for _, job := range []jobs.Job{audit.PartitionsJob(database), sealer.Job(), exporter.Job(), retentionJob} {
		if err := runner.Add(job); err != nil {
			return err
		}
	}
	background, stopBackground := context.WithCancel(ctx)
	var running sync.WaitGroup
	defer running.Wait()
	defer stopBackground()
	running.Go(func() { bus.Run(background) })
	running.Go(func() { runner.Run(background) })
	running.Go(func() { keySet.Run(background) })
	if oidcSvc != nil {
		// Readiness does not wait for it: a load balancer that took the
		// replica out would cut off break-glass and the machine listener too.
		running.Go(func() { oidcSvc.Run(background) })
	}

	return srv.Run(ctx)
}

// readStateKey reads the key that signs the state of a sign-in, which every
// replica shares.
func readStateKey(path string) ([]byte, error) {
	text, err := os.ReadFile(path) //nolint:gosec // G304: the operator chooses the key file
	if err != nil {
		return nil, err
	}
	return authn.ParseStateKey(text)
}

// signInConfiguration returns the settings of oidc that decide which ID
// tokens the server accepts, which person a sign-in is and what roles it
// gives, as the OIDC service takes them: every session records their hash
// with the console's client ID, and every token of the CLI's exchange with
// the CLI's (ST-14). The others, of transport and routine, are left out, so
// that rotating them signs no one out.
func signInConfiguration(oidc config.OIDC) authn.SignInConfiguration {
	return authn.SignInConfiguration{
		Issuer:            oidc.Issuer,
		ClientID:          oidc.ClientID,
		CLIClientID:       oidc.CLIClientID,
		AllowedAlgorithms: oidc.AllowedAlgorithms,
		ExternalIDClaim:   oidc.ExternalIDClaim,
		GroupsClaim:       oidc.GroupsClaim,
		RoleMapping:       oidc.RoleMapping,
	}
}

// traceFlushTimeout bounds how long the last spans may take to leave after
// the listeners have stopped.
const traceFlushTimeout = 5 * time.Second

// checkSchemaAtStart refuses a database whose schema is newer than the
// binary. A database that does not answer yet, or is not migrated yet, only
// delays readiness: the server starts and waits for it.
func checkSchemaAtStart(ctx context.Context, database *db.DB, logger *slog.Logger) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	switch err := database.CheckSchema(ctx); {
	case errors.Is(err, db.ErrSchemaAhead):
		return err
	case err != nil:
		logger.Warn("the database is not ready; the server waits for it, and for whitetower migrate", "error", err.Error())
	default:
		logger.Info("the database schema is current", "version", db.ExpectedVersion())
	}
	return nil
}

func newConfigCommand(load func() (config.Config, error)) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Inspect the configuration",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "print",
		Short: "Print the effective configuration: the file, the environment and the defaults combined",
		Long: "Print the effective configuration as YAML. It holds no secret: settings ending " +
			"in _file name the files that hold them, and those ending in _dir the directories.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			out, err := cfg.YAML()
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(out)
			return err
		},
	})
	return cmd
}

// newHealthcheckCommand checks the operations listener of a local server.
// Distroless images have no shell or curl, so container health checks run
// the binary itself, with the server's configuration.
func newHealthcheckCommand(load func() (config.Config, error)) *cobra.Command {
	return &cobra.Command{
		Use:   "healthcheck",
		Short: "Check that the local server is healthy, for container health checks",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			host, port, err := net.SplitHostPort(cfg.Listeners.Operations.Address)
			if err != nil {
				return err
			}
			if host == "" || host == "0.0.0.0" || host == "::" {
				host = "127.0.0.1"
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 3*time.Second)
			defer cancel()
			url := "http://" + net.JoinHostPort(host, port) + "/healthz"
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if err != nil {
				return err
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return fmt.Errorf("unhealthy: %w", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("unhealthy: %s returned %s", url, resp.Status)
			}
			return nil
		},
	}
}

// lookup returns the value of a variable in environ.
func lookup(environ []string, name string) string {
	for _, kv := range environ {
		if n, v, ok := strings.Cut(kv, "="); ok && n == name {
			return v
		}
	}
	return ""
}
