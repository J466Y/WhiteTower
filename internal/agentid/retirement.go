package agentid

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/J466Y/WhiteTower/internal/agentid/agentiddb"
	"github.com/J466Y/WhiteTower/internal/audit"
	"github.com/J466Y/WhiteTower/internal/platform/db"
	"github.com/J466Y/WhiteTower/internal/platform/notify"
)

// Retirement revokes the credentials of an agent that retires (T14; plan
// P1-05, step 3), in the transition's transaction, so that a retired agent
// keeps no live credential whatever a later change of the token endpoint's
// gate decides, and the audit log records the end of each credential. It
// implements the inventory's Credentials. It stands apart from Credentials,
// which reads the inventory, so that cmd/whitetower/main.go makes it before
// the inventory.
type Retirement struct {
	writer   *audit.Writer
	announce announcer
}

// NewRetirement returns the retirement of credentials, which records its
// events through writer, and announces its revocations on bus once the
// retirement commits.
func NewRetirement(writer *audit.Writer, bus notify.Bus, logger *slog.Logger) *Retirement {
	return &Retirement{writer: writer, announce: announcer{bus: bus, logger: logger}}
}

// Retire revokes every active credential of the agent, in tx, for the
// reason agent_retired, by the person who retires it, at the time given, and
// records one event per credential: at most maxActive of them. The
// transition calls it once it holds the agent's row, its governance state
// and its use case, and before it takes its version. It takes the agent's
// credential lock first, so that a registration under way either commits
// before and is revoked here, or waits, then finds the agent retired.
func (r *Retirement) Retire(ctx context.Context, tx *db.Tx, agentID, by uuid.UUID, at time.Time) error {
	q := agentiddb.New(tx)
	if err := lockHolder(ctx, q, agentID); err != nil {
		return err
	}
	revoked, err := q.RevokeAgentCredentials(ctx, agentiddb.RevokeAgentCredentialsParams{RevokedAt: at, RevokedBy: by, AgentID: agentID})
	if err != nil {
		return fmt.Errorf("revoking the credentials: %w", err)
	}
	// Only a person retires an agent (plan P1-04, the maintainer's decision
	// of 2026-11-12).
	actor := map[string]any{"type": "human", "id": by.String()}
	if len(revoked) > 0 {
		r.announce.revoked(tx)
	}
	h := holder{kind: "agent", id: agentID}
	for _, thumbprint := range revoked {
		if err := recordRevoked(ctx, r.writer, tx, h, thumbprint, "agent_retired", "", actor); err != nil {
			return err
		}
	}
	return nil
}
