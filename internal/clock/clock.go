// Package clock reads the time round trips are measured with. Go's monotonic
// clock advances in steps of a millisecond or more on Windows, which would round
// every round trip on a local network to zero or one step; there the performance
// counter is read instead.
package clock

import "time"

// Now returns the current time, with a monotonic reading of under a microsecond's
// resolution on every platform. A round trip must subtract two values that both
// came from Now: against time.Now, the difference carries Go's clock steps again.
func Now() time.Time { return now() }

// Since is Now().Sub(t).
func Since(t time.Time) time.Duration { return Now().Sub(t) }
