// Package progress carries updates from a running measurement to its display.
// Events carry no measurements into the result.
package progress

import (
	"context"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

type Kind uint8

const (
	Begin         Kind = iota + 1 // a step starts
	End                           // one check of the step ended
	Rate                          // current rate in one direction
	Hold                          // connections held during a capacity check
	Scan                          // progress through a pass of a port scan
	Tick                          // a stability window was measured
	TimelineEvent                 // a point event or an updated stability interval
	Wait                          // a pause before a check, with Elapsed of Duration
)

type Event struct {
	Kind   Kind
	Family string // "ipv4", "ipv6", or empty when unknown or not family-specific
	Check  string // the check ID, except on Begin

	Checks      []string      // Begin: check IDs in result order
	Step, Steps int           // Begin: 1-based step and total steps
	Status      result.Status // End

	Direction     string  // Rate: "download" or "upload"
	BitsPerSecond float64 // Rate

	Target, Active int    // Hold
	Drops          uint64 // Hold

	Pass, Done, Total, Reached int  // Scan
	Paused                     bool // Scan

	Elapsed, Duration time.Duration // Tick, Wait
	P50Ms, LossPct    *float64      // Tick: nil when unavailable
	EventCount        int           // Tick
	Timeline          result.Event  // TimelineEvent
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

// RateFunc reports one direction's current estimate in bits per second.
type RateFunc func(direction string, bps float64)

// Rates returns a reporter for this check and family, or nil without a receiver.
func Rates(ctx context.Context, check, family string) RateFunc {
	if ctx.Value(contextKey{}) == nil {
		return nil
	}
	return func(direction string, bps float64) {
		Send(ctx, Event{Kind: Rate, Check: check, Family: family, Direction: direction, BitsPerSecond: bps})
	}
}

// Sample reads one direction once a second until phase ends. Call the returned
// function after ending the phase to join the sampler before reporting the next step.
func (f RateFunc) Sample(phase context.Context, direction string, rate func() (float64, bool)) func() {
	if f == nil {
		return func() {}
	}
	tick := time.NewTicker(time.Second)
	var worker sync.WaitGroup
	worker.Go(func() {
		defer tick.Stop()
		for {
			select {
			case <-phase.Done():
				return
			case <-tick.C:
				if bps, ok := rate(); ok {
					f(direction, bps)
				}
			}
		}
	})
	return worker.Wait
}
