package agentid

import "context"

// Refresh reads the key directory and the keys' rotation state once, as Run
// does at each turn.
func (s *KeySet) Refresh(ctx context.Context) { s.refresh(ctx) }

// Timings of the rotation, for its tests.
const (
	PromotionDelay    = promotionDelay
	RetiredWindow     = retiredWindow
	SecretPropagation = secretPropagation
	StaleAfter        = staleAfter
)
