package inventory

import (
	"errors"
	"testing"
)

// The gate of costly reads lets each caller in once at a time, and no more
// callers than its limit, until one of them leaves. A function that let a
// caller out does nothing more when it runs again, even once the caller came
// back in.
func TestTheGateLetsInOneReadPerCallerAndAFewInAll(t *testing.T) {
	g := newGate(2, searchesBusy)
	enter := func(caller string) func() {
		t.Helper()
		leave, err := g.enter(caller)
		if err != nil {
			t.Fatalf("%s did not enter: %v", caller, err)
		}
		return leave
	}
	busy := func(caller string) {
		t.Helper()
		var r *Refusal
		if _, err := g.enter(caller); !errors.As(err, &r) || r.Kind != Busy {
			t.Fatalf("%s entered: %v, want a Busy refusal", caller, err)
		}
	}
	leaveA := enter("a")
	busy("a")
	leaveB := enter("b")
	busy("c")
	leaveA()
	enter("a")
	leaveA()
	busy("a")
	busy("c")
	leaveB()
	enter("c")
}
