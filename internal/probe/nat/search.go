package nat

import (
	"context"
	"time"
)

// Sizes are whole IP packets in bytes. The search never goes above 1500: no
// common Internet path carries more, and a larger answer is no more useful.
const (
	sizeTop     = 1500
	sizeBase    = 1200 // RFC 8899's BASE_PLPMTU
	probeTries  = 3    // RFC 8899's MAX_PROBES
	searchLimit = time.Minute
	maxRetries  = 3 // known-good sizes lost in a row before the search gives up
)

// probeFunc sends one probe of size bytes and reports whether its answer came
// back; err is a reason to stop, such as an exhausted budget.
type probeFunc func(ctx context.Context, size int) (bool, error)

// search is where a path MTU search ended: Lo got through and Hi did not, or
// Hi is 0 when the top got through. Stopped means it ran out of time, budget or
// retries before Lo and Hi met; Lo is then only a lower bound.
type search struct {
	Lo, Hi  int
	Stopped bool
	Retries int // known-good sizes lost and probed again
}

// findPMTU searches [small, top] for the largest size that gets through, three
// tries a size. A size that does not get through is believed only once the
// largest known-good size still does, so random loss does not read as too big
// (RFC 8899 §4.3). ok is false when not even small gets through.
func findPMTU(ctx context.Context, probe probeFunc, small, top int) (s search, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, searchLimit)
	defer cancel()
	// try reports whether size got through, and alive whether the search may go on.
	try := func(size int) (got, alive bool) {
		for range probeTries {
			got, err := probe(ctx, size)
			if err != nil || ctx.Err() != nil {
				return false, false
			}
			if got {
				return true, true
			}
		}
		return false, true
	}
	if got, alive := try(small); !got || !alive {
		return search{}, false
	}
	s.Lo = small
	steps := []int{top}
	if base := min(sizeBase, top-1); base > small {
		steps = append(steps, base)
	}
	for _, size := range steps {
		got, alive := try(size)
		switch {
		case !alive:
			s.Stopped = true
			return s, true
		case got:
			s.Lo = size
		default:
			s.Hi = size
		}
		if got {
			break
		}
	}
	if s.Lo == top {
		return s, true
	}
	lost := 0
	for s.Hi-s.Lo > 1 {
		mid := (s.Lo + s.Hi) / 2
		got, alive := try(mid)
		if !alive {
			s.Stopped = true
			return s, true
		}
		if got {
			s.Lo, lost = mid, 0
			continue
		}
		still, alive := try(s.Lo)
		switch {
		case !alive:
			s.Stopped = true
			return s, true
		case still:
			s.Hi, lost = mid, 0
		case lost >= maxRetries:
			s.Stopped = true
			return s, true
		default:
			lost++
			s.Retries++
		}
	}
	return s, true
}
