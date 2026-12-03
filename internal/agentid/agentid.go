// Package agentid is the identity of agents and modules (plan P1-05;
// ADR-0010): the credentials they authenticate with, public keys whose
// private halves White Tower never holds (AID-02), and, in later parts of
// the plan, the token endpoint that issues them access tokens when
// governance allows it. Every change commits with its audit event (AUD-01).
package agentid

import "fmt"

// RefusalKind says why the identity domain refuses a request, so that each
// API maps it to its own codes.
type RefusalKind int

const (
	// Invalid is a request that is malformed or incomplete, such as a key
	// that the core does not accept.
	Invalid RefusalKind = iota + 1
	// NotFound names a resource that does not exist, or that the caller may
	// not see.
	NotFound
	// Forbidden is a request that the caller may not make.
	Forbidden
	// Conflict is a request that the resource's state does not allow.
	Conflict
)

// Refusal is a request that the identity domain refuses. Its detail tells
// the client why, names nothing internal, and never repeats key material.
type Refusal struct {
	Kind   RefusalKind
	Detail string
}

func (r *Refusal) Error() string { return r.Detail }

func refuse(kind RefusalKind, format string, args ...any) *Refusal {
	return &Refusal{Kind: kind, Detail: fmt.Sprintf(format, args...)}
}
