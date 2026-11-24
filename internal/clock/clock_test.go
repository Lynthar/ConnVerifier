package clock

import (
	"testing"
	"time"
)

// The clock moves in steps far below a millisecond: Go's own on Windows steps by
// one or more, which is what this package exists to avoid.
func TestNowResolution(t *testing.T) {
	smallest := time.Hour
	start := Now()
	last := start
	for Since(start) < 50*time.Millisecond {
		n := Now()
		if d := n.Sub(last); d > 0 {
			smallest = min(smallest, d)
			last = n
		} else if d < 0 {
			t.Fatalf("the clock went back by %v", -d)
		}
	}
	if smallest > 50*time.Microsecond {
		t.Fatalf("smallest step %v; want under 50 µs", smallest)
	}
}

// It keeps pace with Go's clock, so deadlines and schedules set against either agree.
func TestNowKeepsPace(t *testing.T) {
	a, b := Now(), time.Now()
	time.Sleep(200 * time.Millisecond)
	ours, gos := Since(a), time.Since(b)
	if d := ours - gos; d < -20*time.Millisecond || d > 20*time.Millisecond {
		t.Fatalf("200 ms of sleep: %v on this clock, %v on Go's", ours, gos)
	}
}
