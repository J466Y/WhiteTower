// Package metrics holds the server's Prometheus metrics, served at /metrics
// on the operations listener. White Tower's own metrics are prefixed
// whitetower_; the Go runtime and process metrics keep the go_ and process_
// names that dashboards expect.
package metrics

import (
	"net/http"
	"runtime"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/J466Y/WhiteTower/internal/version"
)

// Namespace prefixes White Tower's metrics.
const Namespace = "whitetower"

// NewRegistry returns a registry with the Go runtime and process metrics and
// whitetower_build_info. It is not Prometheus's global registry, so no
// library adds metrics to it unseen.
func NewRegistry(v version.Info) *prometheus.Registry {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Namespace:   Namespace,
			Name:        "build_info",
			Help:        "Always 1; the labels describe the running build.",
			ConstLabels: prometheus.Labels{"version": v.Version, "commit": v.Commit, "go_version": runtime.Version()},
		}, func() float64 { return 1 }),
	)
	return reg
}

// Handler serves the metrics of reg.
func Handler(reg *prometheus.Registry) http.Handler {
	return promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
}

// HTTP holds the request metrics of the HTTP listeners.
type HTTP struct {
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
	inFlight *prometheus.GaugeVec
	limited  *prometheus.CounterVec
}

// NewHTTP registers the request metrics with reg.
func NewHTTP(reg prometheus.Registerer) *HTTP {
	m := &HTTP{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace,
			Subsystem: "http",
			Name:      "requests_total",
			Help:      "Requests handled, by listener, method, route and status code.",
		}, []string{"listener", "method", "route", "code"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: Namespace,
			Subsystem: "http",
			Name:      "request_duration_seconds",
			Help:      "Time spent on requests, by listener, method and route; long-lived streams count when they end.",
			Buckets:   prometheus.DefBuckets,
		}, []string{"listener", "method", "route"}),
		inFlight: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: Namespace,
			Subsystem: "http",
			Name:      "requests_in_flight",
			Help:      "Requests being handled, open streams included, by listener.",
		}, []string{"listener"}),
		limited: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace,
			Subsystem: "http",
			Name:      "requests_rate_limited_total",
			Help:      "Requests refused because their client exceeded its rate, by listener.",
		}, []string{"listener"}),
	}
	reg.MustRegister(m.requests, m.duration, m.inFlight, m.limited)
	return m
}

// RateLimited returns the counter of the requests refused on a listener
// because their client exceeded its rate.
func (m *HTTP) RateLimited(listener string) prometheus.Counter {
	return m.limited.WithLabelValues(listener)
}

// InFlight returns the gauge of the requests in flight on a listener.
func (m *HTTP) InFlight(listener string) prometheus.Gauge {
	return m.inFlight.WithLabelValues(listener)
}

// Observe records a request that has ended. The route is the pattern that
// matched it, never its path, so that clients cannot add series at will.
func (m *HTTP) Observe(listener, method, route string, code int, took time.Duration) {
	method = Method(method)
	m.requests.WithLabelValues(listener, method, route, strconv.Itoa(code)).Inc()
	m.duration.WithLabelValues(listener, method, route).Observe(took.Seconds())
}

// RPC holds the metrics of the module API's calls. Procedures are those the
// server serves: a call to any other never reaches them.
type RPC struct {
	handled  *prometheus.CounterVec
	duration *prometheus.HistogramVec
	streams  *prometheus.GaugeVec
}

// NewRPC registers the module API's metrics with reg.
func NewRPC(reg prometheus.Registerer) *RPC {
	m := &RPC{
		handled: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace,
			Subsystem: "rpc",
			Name:      "server_handled_total",
			Help:      "Module API calls that ended, by procedure and code.",
		}, []string{"procedure", "code"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: Namespace,
			Subsystem: "rpc",
			Name:      "server_duration_seconds",
			Help:      "Time spent on unary module API calls, by procedure.",
			Buckets:   prometheus.DefBuckets,
		}, []string{"procedure"}),
		streams: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: Namespace,
			Subsystem: "rpc",
			Name:      "server_open_streams",
			Help:      "Module API streams open, such as the Watch streams of connected instances, by procedure.",
		}, []string{"procedure"}),
	}
	reg.MustRegister(m.handled, m.duration, m.streams)
	return m
}

// Refused counts a call refused before its handler ran, such as one without
// a valid token.
func (m *RPC) Refused(procedure, code string) {
	m.handled.WithLabelValues(procedure, code).Inc()
}

// Started counts a call whose handler runs; the returned function records
// its end, with its code.
func (m *RPC) Started(procedure string, stream bool) func(code string) {
	start := time.Now()
	if stream {
		m.streams.WithLabelValues(procedure).Inc()
	}
	return func(code string) {
		m.handled.WithLabelValues(procedure, code).Inc()
		if stream {
			m.streams.WithLabelValues(procedure).Dec()
		} else {
			m.duration.WithLabelValues(procedure).Observe(time.Since(start).Seconds())
		}
	}
}

// Jobs holds the metrics of the background jobs. A replica reports the runs
// of the jobs it leads.
type Jobs struct {
	leader      *prometheus.GaugeVec
	lastRun     *prometheus.GaugeVec
	lastSuccess *prometheus.GaugeVec
	duration    *prometheus.HistogramVec
	failures    *prometheus.CounterVec
}

// NewJobs registers the metrics of the background jobs with reg.
func NewJobs(reg prometheus.Registerer) *Jobs {
	m := &Jobs{
		leader: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: Namespace,
			Subsystem: "job",
			Name:      "leader",
			Help:      "1 on the replica that leads the job, 0 on the others.",
		}, []string{"job"}),
		lastRun: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: Namespace,
			Subsystem: "job",
			Name:      "last_run_timestamp_seconds",
			Help:      "When the job's last run on this replica ended, in seconds since the Unix epoch.",
		}, []string{"job"}),
		lastSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: Namespace,
			Subsystem: "job",
			Name:      "last_success_timestamp_seconds",
			Help:      "When the job's last successful run on this replica ended, in seconds since the Unix epoch.",
		}, []string{"job"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: Namespace,
			Subsystem: "job",
			Name:      "duration_seconds",
			Help:      "Time spent on the job's runs.",
			Buckets:   prometheus.ExponentialBuckets(0.005, 4, 10),
		}, []string{"job"}),
		failures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace,
			Subsystem: "job",
			Name:      "failures_total",
			Help:      "Runs of the job that failed.",
		}, []string{"job"}),
	}
	reg.MustRegister(m.leader, m.lastRun, m.lastSuccess, m.duration, m.failures)
	return m
}

// Leading records whether this replica leads the job.
func (m *Jobs) Leading(job string, leading bool) {
	v := 0.0
	if leading {
		v = 1
	}
	m.leader.WithLabelValues(job).Set(v)
}

// Ran records a run of the job that ended at end, after took.
func (m *Jobs) Ran(job string, took time.Duration, end time.Time, succeeded bool) {
	m.duration.WithLabelValues(job).Observe(took.Seconds())
	m.lastRun.WithLabelValues(job).Set(float64(end.UnixMilli()) / 1000)
	if succeeded {
		m.lastSuccess.WithLabelValues(job).Set(float64(end.UnixMilli()) / 1000)
	} else {
		m.failures.WithLabelValues(job).Inc()
	}
}

// Notify holds the metrics of the notifications across replicas.
type Notify struct {
	connected prometheus.Gauge
	received  *prometheus.CounterVec
	resyncs   *prometheus.CounterVec
}

// NewNotify registers the metrics of the notifications with reg.
func NewNotify(reg prometheus.Registerer) *Notify {
	m := &Notify{
		connected: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: Namespace,
			Subsystem: "notify",
			Name:      "listener_connected",
			Help:      "1 while the replica listens for notifications from the others, 0 while it reconnects.",
		}),
		received: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace,
			Subsystem: "notify",
			Name:      "received_total",
			Help:      "Notifications received, by channel.",
		}, []string{"channel"}),
		resyncs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace,
			Subsystem: "notify",
			Name:      "resyncs_total",
			Help: "Times a subscriber was told to re-read what it follows, by reason: listening (the replica " +
				"started listening for it, when it subscribed or after a reconnection) or overflow (it fell behind).",
		}, []string{"reason"}),
	}
	reg.MustRegister(m.connected, m.received, m.resyncs)
	return m
}

// Connected records whether the listener is connected.
func (m *Notify) Connected(connected bool) {
	v := 0.0
	if connected {
		v = 1
	}
	m.connected.Set(v)
}

// Received counts a notification received on channel.
func (m *Notify) Received(channel string) { m.received.WithLabelValues(channel).Inc() }

// Resynced counts a subscriber told to re-read what it follows.
func (m *Notify) Resynced(reason string) { m.resyncs.WithLabelValues(reason).Inc() }

// OIDC holds the metrics of sign-in through OpenID Connect.
type OIDC struct {
	discovered prometheus.Gauge
}

// NewOIDC registers the metrics of sign-in with reg. The server registers
// them only when sign-in is on, so that a server without it reports no
// identity provider as missing.
func NewOIDC(reg prometheus.Registerer) *OIDC {
	m := &OIDC{
		discovered: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: Namespace,
			Subsystem: "oidc",
			Name:      "provider_discovered",
			Help: "1 once this replica has discovered the identity provider, so that people can sign in; " +
				"0 while it retries, and sign-in and the token exchange answer 503.",
		}),
	}
	reg.MustRegister(m.discovered)
	return m
}

// Discovered records that the replica has discovered the identity provider.
func (m *OIDC) Discovered() { m.discovered.Set(1) }

// SignIns holds the metrics of people's sign-ins, through OpenID Connect and
// break-glass.
type SignIns struct {
	total *prometheus.CounterVec
}

// NewSignIns registers the metrics of sign-ins with reg.
func NewSignIns(reg prometheus.Registerer) *SignIns {
	m := &SignIns{
		total: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace,
			Subsystem: "auth",
			Name:      "sign_ins_total",
			Help: "Sign-ins that ended, by method (oidc from a browser, token_exchange from the CLI, breakglass) " +
				"and result: success; error, when the server or the identity provider failed; or the reason of " +
				"a refusal, which the log gives too, with the principal's ID when there is one.",
		}, []string{"method", "result"}),
	}
	reg.MustRegister(m.total)
	return m
}

// Ended counts a sign-in through method that ended with result. Both are
// the server's own words, never a value that a client chose.
func (m *SignIns) Ended(method, result string) { m.total.WithLabelValues(method, result).Inc() }

// Audit holds the metrics of the audit log's sealer, on the replica that
// runs it.
type Audit struct {
	delay             prometheus.Histogram
	claim             prometheus.Histogram
	sealed            prometheus.Counter
	size              prometheus.Gauge
	lastCheckpoint    prometheus.Gauge
	failures          prometheus.Counter
	exported          *prometheus.CounterVec
	cursor            *prometheus.GaugeVec
	lag               *prometheus.GaugeVec
	exportFailures    *prometheus.CounterVec
	exportDuration    *prometheus.HistogramVec
	partitionsDropped prometheus.Counter
	prunedLeaves      prometheus.Counter
}

// NewAudit registers the metrics of the sealer with reg.
func NewAudit(reg prometheus.Registerer) *Audit {
	m := &Audit{
		delay: prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: Namespace, Subsystem: "audit", Name: "sealing_delay_seconds",
			Help:    "Time from an event's ingestion to its sealing into the Merkle tree (NFR-09).",
			Buckets: []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60},
		}),
		claim: prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: Namespace, Subsystem: "audit", Name: "claim_seconds",
			Help:    "Time to take a batch of events off the queue of events to seal.",
			Buckets: prometheus.ExponentialBuckets(0.001, 4, 8),
		}),
		sealed: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: Namespace, Subsystem: "audit", Name: "sealed_total",
			Help: "Events sealed into the Merkle tree.",
		}),
		size: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: Namespace, Subsystem: "audit", Name: "tree_size",
			Help: "Leaves of the Merkle tree.",
		}),
		lastCheckpoint: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: Namespace, Subsystem: "audit", Name: "last_checkpoint_timestamp_seconds",
			Help: "When the sealer last signed a checkpoint, in seconds since the Unix epoch.",
		}),
		failures: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: Namespace, Subsystem: "audit", Name: "sealing_failures_total",
			Help: "Rounds of the sealer that failed; the next one reloads the tree from the database.",
		}),
		exported: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace, Subsystem: "audit", Name: "exported_total",
			Help: "Events exported, by sink.",
		}, []string{"sink"}),
		cursor: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: Namespace, Subsystem: "audit", Name: "export_cursor_leaf_index",
			Help: "Highest leaf index exported, by sink.",
		}, []string{"sink"}),
		lag: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: Namespace, Subsystem: "audit", Name: "export_lag",
			Help: "Leaves waiting to be exported, by sink.",
		}, []string{"sink"}),
		exportFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace, Subsystem: "audit", Name: "export_failures_total",
			Help: "Export batches that failed, by sink.",
		}, []string{"sink"}),
		exportDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: Namespace, Subsystem: "audit", Name: "export_duration_seconds",
			Help:    "Time taken to ship an export batch, by sink.",
			Buckets: prometheus.DefBuckets,
		}, []string{"sink"}),
		partitionsDropped: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: Namespace, Subsystem: "audit", Name: "partitions_dropped_total",
			Help: "Audit monthly partition tables dropped by retention.",
		}),
		prunedLeaves: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: Namespace, Subsystem: "audit", Name: "pruned_leaves_total",
			Help: "Leaves whose events were pruned by retention.",
		}),
	}
	reg.MustRegister(m.delay, m.claim, m.sealed, m.size, m.lastCheckpoint, m.failures,
		m.exported, m.cursor, m.lag, m.exportFailures, m.exportDuration,
		m.partitionsDropped, m.prunedLeaves)
	return m
}

// Claimed records the time a batch took to claim.
func (m *Audit) Claimed(took time.Duration) { m.claim.Observe(took.Seconds()) }

// Sealed records an event sealed after delay, and the tree's new size.
func (m *Audit) Sealed(delay time.Duration, size int64) {
	m.delay.Observe(delay.Seconds())
	m.sealed.Inc()
	m.size.Set(float64(size))
}

// Size records the tree's size.
func (m *Audit) Size(size int64) { m.size.Set(float64(size)) }

// Checkpointed records a checkpoint signed at t.
func (m *Audit) Checkpointed(t time.Time) { m.lastCheckpoint.Set(float64(t.UnixMilli()) / 1000) }

// Failed counts a failed round.
func (m *Audit) Failed() { m.failures.Inc() }

// Exported records count events exported to sink.
func (m *Audit) Exported(sink string, count int) {
	m.exported.WithLabelValues(sink).Add(float64(count))
}

// ExportCursor records the latest leaf index exported to sink.
func (m *Audit) ExportCursor(sink string, index int64) {
	m.cursor.WithLabelValues(sink).Set(float64(index))
}

// ExportLag records the number of leaves waiting to be exported to sink.
func (m *Audit) ExportLag(sink string, lag int64) {
	m.lag.WithLabelValues(sink).Set(float64(lag))
}

// ExportFailed records a failed export batch for sink.
func (m *Audit) ExportFailed(sink string) {
	m.exportFailures.WithLabelValues(sink).Inc()
}

// ExportDuration records the time spent exporting a batch to sink.
func (m *Audit) ExportDuration(sink string, took time.Duration) {
	m.exportDuration.WithLabelValues(sink).Observe(took.Seconds())
}

// PartitionDropped records an audit partition dropped by retention, and how many leaves it held.
func (m *Audit) PartitionDropped(leaves int64) {
	m.partitionsDropped.Inc()
	if leaves > 0 {
		m.prunedLeaves.Add(float64(leaves))
	}
}

// TokenKeys holds the metrics of the keys that sign access tokens, as each
// replica holds them (plan P1-05, decision 9).
type TokenKeys struct {
	unavailable *prometheus.GaugeVec
	published   prometheus.Gauge
}

// tokenSigningReasons are why a replica cannot sign access tokens.
var tokenSigningReasons = []string{"no_active_key", "private_key_missing", "stale"}

// NewTokenKeys registers the metrics of the token keys with reg. Every reason
// reads 0 until the replica says otherwise.
func NewTokenKeys(reg prometheus.Registerer) *TokenKeys {
	m := &TokenKeys{
		unavailable: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: Namespace, Name: "token_signing_unavailable",
			Help: "1, for one reason, while this replica cannot sign access tokens: no_active_key, when no key is " +
				"active; private_key_missing, when its key directory lacks the active key, and its JWKS answers " +
				"503; stale, when it has not read the keys from the database for 30 seconds, and its JWKS " +
				"answers 503. 0 for every reason while it can.",
		}, []string{"reason"}),
		published: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: Namespace, Name: "token_keys_published",
			Help: "Keys in the JWKS of this replica: next, active and recently retired keys whose private " +
				"halves its key directory holds.",
		}),
	}
	for _, reason := range tokenSigningReasons {
		m.unavailable.WithLabelValues(reason).Set(0)
	}
	reg.MustRegister(m.unavailable, m.published)
	return m
}

// Unavailable records why the replica cannot sign access tokens, as
// no_active_key, private_key_missing or stale, or that it can, when reason is
// empty.
func (m *TokenKeys) Unavailable(reason string) {
	for _, r := range tokenSigningReasons {
		v := 0.0
		if r == reason {
			v = 1
		}
		m.unavailable.WithLabelValues(r).Set(v)
	}
}

// Published records how many keys the replica's JWKS holds.
func (m *TokenKeys) Published(n int) { m.published.Set(float64(n)) }

// Tokens holds the metrics of the token endpoint (plan P1-05, step 4).
type Tokens struct {
	issued  *prometheus.CounterVec
	refused *prometheus.CounterVec
}

// NewTokens registers the metrics of the token endpoint with reg.
func NewTokens(reg prometheus.Registerer) *Tokens {
	m := &Tokens{
		issued: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace, Name: "access_tokens_issued_total",
			Help: "Access tokens issued, by holder: agent or module.",
		}, []string{"holder"}),
		refused: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace, Name: "token_requests_refused_total",
			Help: "Token requests refused, by reason: the OAuth error the client got (invalid_request, " +
				"invalid_client, invalid_scope, invalid_target, unauthorized_client, unsupported_grant_type); " +
				"rate_limited, by the limit per address or per client; busy, when the endpoint's share of the " +
				"database's connections was taken; unavailable, while the replica cannot sign. The audit log " +
				"tells why a verified client was refused.",
		}, []string{"reason"}),
	}
	reg.MustRegister(m.issued, m.refused)
	return m
}

// Issued counts a token issued to a holder, agent or module.
func (m *Tokens) Issued(holder string) { m.issued.WithLabelValues(holder).Inc() }

// Refused counts a token request refused for reason, one of the server's
// own words, never a value that a client chose.
func (m *Tokens) Refused(reason string) { m.refused.WithLabelValues(reason).Inc() }

// Method returns a standard HTTP method as it is, and anything else as
// _OTHER, as the OpenTelemetry conventions do: clients choose the method.
func Method(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return method
	default:
		return "_OTHER"
	}
}
