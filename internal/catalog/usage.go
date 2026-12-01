package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/catalog/catalogdb"
	"github.com/J466Y/WhiteTower/internal/inventory"
	"github.com/J466Y/WhiteTower/internal/platform/clock"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/jobs"
	"github.com/J466Y/WhiteTower/internal/platform/logging"
)

// The use of enabled tooling (plan P1-16, step 3; CAT-09). Each enabled entry
// keeps when its agent last used it, never by a write per decision: a job
// reads the audit log in the order of its leaves, which the sealer appends
// once their events are committed, so that no event committed late is ever
// passed over, and keeps the leaf it reached in job_state. Periodic reviews
// (plan P1-04, step 6) list the enabled tooling unused for the setting
// lifecycle.review_unused_tooling_days as candidates to disable.

// The job that keeps agent_tooling.last_used_at.
const (
	usageJob = "tooling-last-used"
	// usageEvery is how often the job runs; it then reads every leaf that
	// the sealer appended since its last run.
	usageEvery = time.Minute
	// usageBatch bounds the leaves that one transaction of the job reads,
	// so that it never holds a read of the audit log for long.
	usageBatch = 5000
)

// UsageOptions are what the use of enabled tooling needs from the rest of
// the core.
type UsageOptions struct {
	// DB holds the audit log and the agents' tooling.
	DB *db.DB
	// Clock dates each use, and the period of the candidates to disable.
	Clock clock.Clock
	// Logger receives the events that the job passes over.
	Logger *slog.Logger
}

// Usage keeps when each enabled entry was last used, and tells which ones an
// agent has not used recently.
type Usage struct {
	db     *db.DB
	clk    clock.Clock
	logger *slog.Logger
}

// NewUsage returns the use of enabled tooling.
func NewUsage(opts UsageOptions) *Usage {
	return &Usage{db: opts.DB, clk: opts.Clock, logger: opts.Logger}
}

var _ inventory.Tooling = (*Usage)(nil)

// Unused returns the tools and models enabled for the agent that it has used
// neither within the setting lifecycle.review_unused_tooling_days nor since
// they were enabled, as tx sees them: the candidates to disable that a
// review lists (CAT-09). It is a plain read that waits for no lock. A setting
// outside its rules fails the read, and no default stands in for it.
func (u *Usage) Unused(ctx context.Context, tx *db.Tx, agentID uuid.UUID) ([]inventory.UnusedTool, error) {
	q := catalogdb.New(tx)
	period, err := unusedPeriod(ctx, q)
	if err != nil {
		return nil, err
	}
	rows, err := q.UnusedTooling(ctx, catalogdb.UnusedToolingParams{AgentID: agentID, Since: u.clk.Now().UTC().Add(-period)})
	if err != nil {
		return nil, fmt.Errorf("reading the agent's unused tooling: %w", err)
	}
	unused := make([]inventory.UnusedTool, len(rows))
	for i, row := range rows {
		unused[i] = inventory.UnusedTool{Key: row.Key, Kind: row.Kind, LastUsedAt: row.LastUsedAt}
	}
	return unused, nil
}

// unusedPeriod reads the setting lifecycle.review_unused_tooling_days: 1 to
// 730 days, as the review intervals are (P1-17, step 6).
func unusedPeriod(ctx context.Context, q *catalogdb.Queries) (time.Duration, error) {
	raw, err := q.SettingValue(ctx, "lifecycle.review_unused_tooling_days")
	if err != nil {
		return 0, fmt.Errorf("reading the setting lifecycle.review_unused_tooling_days: %w", err)
	}
	var days *int
	if err := json.Unmarshal(raw, &days); err != nil || days == nil || *days < 1 || *days > 730 {
		return 0, errors.New("the setting lifecycle.review_unused_tooling_days must be 1 to 730 days")
	}
	return time.Duration(*days) * 24 * time.Hour, nil
}

// Job returns the background job that keeps when each enabled entry was last
// used, which one replica runs at a time.
func (u *Usage) Job() jobs.Job {
	return jobs.Job{Name: usageJob, Schedule: jobs.Every(usageEvery), Run: u.run}
}

// run reads every leaf that the sealer appended since the job's last run, a
// batch at a time, and dates the uses it finds with the run's time on the
// application's clock: a use is late by at most the job's interval, and every
// time that a review compares comes from one clock.
func (u *Usage) run(ctx context.Context) error {
	usedAt := u.clk.Now().UTC()
	for {
		more, err := u.batch(ctx, usedAt)
		if err != nil || !more {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

// batch reads, in a transaction of its own, the leaves after the job's
// position, at most usageBatch of them, records the uses of enabled tooling
// that their events show, and moves the position past them. It reports
// whether more leaves may follow.
func (u *Usage) batch(ctx context.Context, usedAt time.Time) (bool, error) {
	var more bool
	err := u.db.InTx(ctx, func(ctx context.Context, tx *db.Tx) error {
		q := catalogdb.New(tx)
		after, err := q.ReadUpTo(ctx, usageJob)
		if err != nil {
			return fmt.Errorf("reading the job's position: %w", err)
		}
		window := catalogdb.LastLeafWithinParams{After: after, UpTo: after + usageBatch}
		last, err := q.LastLeafWithin(ctx, window)
		if err != nil {
			return fmt.Errorf("reading the audit log's leaves: %w", err)
		}
		if last == after {
			return nil
		}
		events, err := q.UsageEvents(ctx, catalogdb.UsageEventsParams{After: after, UpTo: last})
		if err != nil {
			return fmt.Errorf("reading the audit log's events: %w", err)
		}
		used := catalogdb.MarkToolingUsedParams{UsedAt: usedAt}
		for _, e := range events {
			kind, key, ok := u.useOf(ctx, e)
			if ok {
				used.AgentIds, used.Kinds, used.Keys = append(used.AgentIds, *e.SubjectAgentID), append(used.Kinds, kind), append(used.Keys, key)
			}
		}
		if len(used.Keys) > 0 {
			if err := q.MarkToolingUsed(ctx, used); err != nil {
				return fmt.Errorf("recording when tooling was used: %w", err)
			}
		}
		if err := q.SetReadUpTo(ctx, catalogdb.SetReadUpToParams{Name: usageJob, ReadUpTo: &last}); err != nil {
			return fmt.Errorf("moving the job's position: %w", err)
		}
		more = last == window.UpTo
		return nil
	})
	return more, err
}

// useOf returns the tool or the model that an event shows its agent used: an
// allowed decision on a call, or the execution of a call that the model
// provider ran, which no decision preceded. The event came from an
// enforcement point and is untrusted: one that does not parse, or that
// records no use, is passed over, and the job goes on.
func (u *Usage) useOf(ctx context.Context, e catalogdb.UsageEventsRow) (kind, key string, ok bool) {
	var ev struct {
		Data struct {
			Resource struct {
				Type string `json:"type"`
				ID   string `json:"id"`
			} `json:"resource"`
			Origin string `json:"origin"`
		} `json:"data"`
	}
	if err := json.Unmarshal(e.Canonical, &ev); err != nil {
		u.logger.Log(ctx, slog.LevelWarn, "the use of tooling: an event that does not parse is passed over",
			"audit_id", e.ID.String(), "error", logging.Sanitize(err.Error()))
		return "", "", false
	}
	r := ev.Data.Resource
	switch {
	case r.Type != "tool" && r.Type != "model", r.ID == "":
		return "", "", false
	case e.Type == "whitetower.action.executed.v1" && ev.Data.Origin != "provider":
		// The agent's own calls are known from their decisions.
		return "", "", false
	}
	return r.Type, r.ID, true
}
