package netenv

import "time"

// SleepWatch records intervals when wall time advanced more than five seconds
// beyond monotonic time. Sample it at the start and throughout the measurement.
type SleepWatch struct {
	last, wall time.Time
	gaps       []sleepWindow
}

type sleepWindow struct{ start, end time.Time }

// Sample compares elapsed wall and monotonic time since the previous sample.
func (w *SleepWatch) Sample(now time.Time) {
	wall := now.Round(0)
	if !w.last.IsZero() && wall.Sub(w.wall)-now.Sub(w.last) > 5*time.Second {
		w.gaps = append(w.gaps, sleepWindow{w.last, now})
	}
	w.last, w.wall = now, wall
}

// Overlaps reports whether [start, end) intersects a recorded sleep interval.
func (w *SleepWatch) Overlaps(start, end time.Time) bool {
	for _, gap := range w.gaps {
		if start.Before(gap.end) && gap.start.Before(end) {
			return true
		}
	}
	return false
}
