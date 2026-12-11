package audit

import (
	"fmt"
	"strings"
)

// facts are what the audit log indexes of an event besides its envelope: who
// acted, what was done, how it ended and why. They are read from the event by
// its type's rule, never given apart from it, so that the columns of
// audit_events say what its canonical bytes say.
type facts struct {
	actorType string
	actorID   string // none for the system
	action    string
	outcome   string // none when the type tells no outcome
	reason    string // none when the type tells no reason
}

// rule says where the facts of a type's events are, by members of their data.
type rule struct {
	// actor names who acted, as {"type", "id"}. Without it, the emitter
	// acted, as the event's source tells.
	actor string
	// action names what was done. Without it, the type's name does.
	action string
	// outcome tells how it ended, as outcomes reads it; fixed is the
	// outcome of every event of the type.
	outcome, fixed string
	// reason tells why.
	reason string
}

// rules index every type of the event catalog; LoadCatalog refuses a type
// without one. A plan that adds a type adds its rule.
var rules = map[string]rule{
	// Enforcement points and runtime control: the emitter acted.
	"whitetower.decision.made.v1":      {action: "action", outcome: "decision", reason: "reason"},
	"whitetower.action.executed.v1":    {action: "action", outcome: "outcome"},
	"whitetower.instance.started.v1":   {},
	"whitetower.instance.halted.v1":    {},
	"whitetower.bundle.activated.v1":   {fixed: "success"},
	"whitetower.bundle.rejected.v1":    {fixed: "failure", reason: "reason"},
	"whitetower.lease.expired.v1":      {},
	"whitetower.quarantine.applied.v1": {fixed: "success"},
	"whitetower.quarantine.lifted.v1":  {fixed: "success"},
	// The core: the data names who acted.
	"whitetower.agent.created.v1":           {actor: "actor"},
	"whitetower.agent.lifecycle_changed.v1": {actor: "actor", action: "action"},
	"whitetower.agent.updated.v1":           {actor: "actor"},
	"whitetower.agent.ownership_changed.v1": {actor: "actor", action: "change"},
	"whitetower.use_case.created.v1":        {actor: "actor"},
	"whitetower.use_case.updated.v1":        {actor: "actor"},
	"whitetower.review.changed.v1":          {actor: "actor", action: "change"},
	"whitetower.review.reminded.v1":         {actor: "actor"},
	"whitetower.inventory.exported.v1":      {actor: "actor", fixed: "success"},
	"whitetower.inventory.imported.v1":      {actor: "actor", fixed: "success"},
	"whitetower.inbox.item_dismissed.v1":    {actor: "actor", fixed: "success"},
	"whitetower.credential.registered.v1":   {actor: "actor"},
	"whitetower.credential.revoked.v1":      {actor: "actor", reason: "reason"},
	// The token keys' rotation and withdrawal (plan P1-05): the core acted,
	// on schedule or at the command of someone with access to the
	// deployment, whom no event can name.
	"whitetower.signing_key.changed.v1":   {action: "change", fixed: "success"},
	"whitetower.signing_key.withdrawn.v1": {fixed: "success", reason: "reason"},
	// The token endpoint (plan P1-05): the agent or the module that asked
	// for the token acted.
	"whitetower.access_token.issued.v1":     {actor: "client", fixed: "success"},
	"whitetower.access_token.refused.v1":    {actor: "client", fixed: "failure", reason: "reason"},
	"whitetower.policy.version_approved.v1": {actor: "approver"},
	"whitetower.halt.issued.v1":             {actor: "issuer", reason: "reason"},
	"whitetower.halt.released.v1":           {actor: "approved_by", reason: "reason"},
	"whitetower.audit.checkpoint.v1":        {},
	"whitetower.audit.gap_detected.v1":      {},
	"whitetower.audit.repeat_detected.v1":   {},
	"whitetower.audit.partition_dropped.v1": {fixed: "success", reason: "reason"},
	"whitetower.principal.deactivated.v1":   {actor: "actor", fixed: "success", reason: "reason"},
	"whitetower.principal.reactivated.v1":   {actor: "actor", fixed: "success", reason: "reason"},
	"whitetower.token.created.v1":           {actor: "actor", fixed: "success"},
	"whitetower.token.revoked.v1":           {actor: "actor", fixed: "success", reason: "reason"},
	"whitetower.breakglass.used.v1":         {actor: "actor", fixed: "success"},
	"whitetower.audit.read.v1":              {actor: "actor", fixed: "success"},
	// People's principals and their sessions (plan P1-03).
	"whitetower.principal.created.v1":        {actor: "actor", fixed: "success"},
	"whitetower.principal.groups_changed.v1": {actor: "actor", fixed: "success"},
	"whitetower.principal.adopted.v1":        {actor: "actor", fixed: "success"},
	"whitetower.session.created.v1":          {actor: "actor", fixed: "success"},
	"whitetower.session.revoked.v1":          {actor: "actor", fixed: "success", reason: "reason"},
	"whitetower.service_account.created.v1":  {actor: "actor", fixed: "success"},
	"whitetower.access.revoked_all.v1":       {actor: "actor", fixed: "success", reason: "reason"},
	// The catalog of MCP servers, tools and models (plan P1-16): what a
	// report brings, and what the redaction rules change, has the system as
	// its actor, and a review the reviewer.
	"whitetower.catalog.discovered.v1":         {actor: "actor"},
	"whitetower.catalog.definition_changed.v1": {actor: "actor"},
	"whitetower.catalog.approved.v1":           {actor: "actor"},
	"whitetower.catalog.declined.v1":           {actor: "actor", reason: "reason"},
	"whitetower.catalog.redacted.v1":           {actor: "actor"},
	// Agents' tooling (plan P1-16): the person who requested, decided,
	// disabled or declared.
	"whitetower.tooling.requested.v1":        {actor: "actor", reason: "reason"},
	"whitetower.tooling.request_declined.v1": {actor: "actor", reason: "reason"},
	"whitetower.tooling.enabled.v1":          {actor: "actor"},
	"whitetower.tooling.disabled.v1":         {actor: "actor", reason: "reason"},
	"whitetower.tooling.observed.v1":         {actor: "actor"},
	// Modules and their manifests (plan P1-07.1): the person who uploaded,
	// decided or revoked.
	"whitetower.module.manifest_changed.v1": {actor: "actor", action: "change", fixed: "success"},
	"whitetower.module.revoked.v1":          {actor: "actor", fixed: "success"},
}

// outcomes maps the outcomes that events tell to those the audit log
// indexes.
var outcomes = map[string]string{
	"allow": "allow", "deny": "deny",
	"succeeded": "success", "failed": "failure", "cancelled": "cancelled", //nolint:misspell // the contracts' spelling
}

// factsOf reads the facts of an event of type t, decoded and checked.
func factsOf(t eventType, event map[string]any) (facts, error) {
	data, _ := event["data"].(map[string]any)
	member := func(name string) string {
		s, _ := data[name].(string)
		return s
	}
	var f facts
	if t.rule.actor != "" {
		actor, _ := data[t.rule.actor].(map[string]any)
		f.actorType, _ = actor["type"].(string)
		f.actorID, _ = actor["id"].(string)
	} else {
		source, _ := event["source"].(string)
		f.actorType, f.actorID = emitter(source)
	}
	if f.action = member(t.rule.action); t.rule.action == "" {
		name, _ := event["type"].(string)
		f.action = action(name)
	}
	f.outcome = t.rule.fixed
	if t.rule.outcome != "" {
		told := member(t.rule.outcome)
		if f.outcome = outcomes[told]; f.outcome == "" {
			return facts{}, fmt.Errorf("the audit log indexes no outcome %q", told)
		}
	}
	f.reason = member(t.rule.reason)
	return f, nil
}

// emitter returns who emitted an event from its source (contracts, section
// 8.2): the agent of an enforcement point inside it, a module by its slug, or
// the core. Ingestion checks the same value against the caller.
func emitter(source string) (actorType, actorID string) {
	parts := strings.Split(strings.TrimPrefix(source, "/"), "/")
	switch {
	case len(parts) == 4 && parts[0] == "agents" && parts[2] == "ep":
		return "agent", parts[1]
	case len(parts) == 3 && parts[0] == "modules":
		return "module", parts[1]
	default:
		return "system", ""
	}
}

// action returns what a type's name says was done: "halt.issued" for
// whitetower.halt.issued.v1.
func action(typeName string) string {
	name := strings.TrimPrefix(typeName, "whitetower.")
	if i := strings.LastIndex(name, ".v"); i > 0 {
		name = name[:i]
	}
	return name
}
