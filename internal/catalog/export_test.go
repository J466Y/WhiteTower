package catalog

import "context"

// ErrRulesChanged is errRulesChanged, for the tests of the redaction job.
var ErrRulesChanged = errRulesChanged

// ApplyRules makes one pass of the redaction job over the catalog with the
// rules that the setting held at the version given, as a pass that read them
// then would.
func (c *Catalog) ApplyRules(ctx context.Context, version int64, raw []byte) error {
	rules, err := parseRedactionRules(raw)
	if err != nil {
		return err
	}
	return c.applyRules(ctx, redactionRules{Rules: rules, version: version})
}
