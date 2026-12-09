package netenv

import (
	"testing"
	"time"
)

func TestSleepWindow(t *testing.T) {
	start := time.Now()
	wake := start.Add(time.Second)
	for _, extra := range []time.Duration{5 * time.Second, 5*time.Second + time.Nanosecond} {
		var watch SleepWatch
		watch.Sample(start)
		watch.wall = watch.wall.Add(-extra)
		watch.Sample(wake)
		for _, tt := range []struct {
			start, end time.Time
			overlap    bool
		}{{start.Add(-time.Second), start, false}, {start.Add(-time.Second), wake, true},
			{start, wake.Add(time.Second), true}, {wake, wake.Add(time.Second), false}} {
			if got := watch.Overlaps(tt.start, tt.end); got != (tt.overlap && extra > 5*time.Second) {
				t.Errorf("wall advanced an extra %s, interval [%s,%s): overlap %t", extra, tt.start, tt.end, got)
			}
		}
	}
}
