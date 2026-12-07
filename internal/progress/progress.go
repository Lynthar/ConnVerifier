// Package progress carries updates from a running measurement to its display.
// Events carry no measurements into the result.
package progress

import (
	"context"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

type Kind uint8

const (
	Begin Kind = iota + 1 // a step starts
	End                   // one check of the step ended
	Rate                  // goodput over the last interval
	Hold                  // connections held during a capacity check
	Scan                  // progress through a pass of a port scan
)

type Event struct {
	Kind   Kind
	Family string // "ipv4", "ipv6", or empty when unknown or not family-specific
	Check  string // End, Rate, Hold, Scan: the check ID

	Checks      []string      // Begin: check IDs in result order
	Step, Steps int           // Begin: 1-based step and total steps
	Status      result.Status // End

	Direction     string  // Rate: "download" or "upload"
	BitsPerSecond float64 // Rate

	Target, Active int    // Hold
	Drops          uint64 // Hold

	Pass, Done, Total, Reached int  // Scan
	Paused                     bool // Scan
}

// Func receives events. It may be called from several goroutines at once and
// must return promptly because it runs on the measurement's own goroutines.
type Func func(Event)

type contextKey struct{}

// With attaches f to ctx. A nil f leaves ctx unchanged.
func With(ctx context.Context, f Func) context.Context {
	if f == nil {
		return ctx
	}
	return context.WithValue(ctx, contextKey{}, f)
}

// Send delivers e to the receiver on ctx, if any.
func Send(ctx context.Context, e Event) {
	if f, ok := ctx.Value(contextKey{}).(Func); ok {
		f(e)
	}
}
