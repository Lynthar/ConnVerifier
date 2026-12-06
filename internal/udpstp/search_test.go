package udpstp

import (
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

// The rows mirror the pseudocode of RFC 9097 appendix A with its default values.
func TestSearchFeedback(t *testing.T) {
	type fb struct{ seqErr, delay uint32 }
	good, bad, hold := fb{0, 0}, fb{11, 0}, fb{0, 50}
	for _, tc := range []struct {
		name      string
		start     int
		feedback  []fb
		want      int
		congested bool
	}{
		{"clean feedback climbs ten rows at a time", 0, []fb{good, good, good}, 30, false},
		{"ten sequence errors are still clean", 0, []fb{{10, 29}}, 10, false},
		{"delay between the thresholds changes nothing", 40, []fb{hold, {0, 30}, {0, 90}, {10, 90}}, 40, false},
		{"no delay measured changes nothing", 40, []fb{{0, protocol.UDPSTPNoDelay}}, 40, false},
		{"eleven sequence errors step down one row", 40, []fb{bad}, 39, false},
		{"delay over the upper threshold steps down one row", 40, []fb{{0, 91}}, 39, false},
		{"a clean feedback forgets two bad ones", 100, []fb{bad, bad, good}, 108, false},
		{"the third bad feedback in a row confirms congestion and drops thirty rows", 100, []fb{bad, bad, bad}, 68, true},
		{"confirmed below thirty rows, the search returns to the first", 20, []fb{bad, bad, bad}, 0, true},
		{"after congestion every step is one row", 100, []fb{bad, bad, bad, good, good, bad}, 69, true},
		{"the fast climb stops at 1 Gbit/s", 995, []fb{good}, 1000, false},
		{"above 1 Gbit/s the climb is one row", 1000, []fb{good, good}, 1002, false},
		{"above 1 Gbit/s congestion drops one row", 1010, []fb{bad, bad, bad}, 1007, true},
		{"the last row is the top", Rows - 1, []fb{good}, Rows - 1, false},
		{"the first row is the bottom", 0, []fb{bad, bad, bad, bad}, 0, true},
	} {
		s := NewSearch(Defaults)
		s.row = tc.start
		for _, f := range tc.feedback {
			s.Feedback(f.seqErr, f.delay, time.Time{})
		}
		if s.Row() != tc.want || s.Congested() != tc.congested {
			t.Errorf("%s: row %d congested %v, want %d %v", tc.name, s.Row(), s.Congested(), tc.want, tc.congested)
		}
	}
}

// Feedback that stops coming is feedback over a threshold: first 190 ms after the
// last one, then every 50 ms.
func TestSearchOverdue(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	s := NewSearch(Defaults)
	s.row = 100
	s.Feedback(0, 50, t0)
	for _, tc := range []struct {
		after time.Duration
		want  int
	}{
		{190 * time.Millisecond, 100},
		{191 * time.Millisecond, 99},
		{240 * time.Millisecond, 99},
		{241 * time.Millisecond, 98},
		{291 * time.Millisecond, 68}, // the third in a row confirms congestion
		{400 * time.Millisecond, 66},
	} {
		if got := s.Overdue(t0.Add(tc.after)); got != tc.want {
			t.Errorf("%v after the last feedback: row %d, want %d", tc.after, got, tc.want)
		}
	}
	if s.Feedback(0, 0, t0.Add(410*time.Millisecond)); s.Row() != 67 {
		t.Errorf("a clean feedback after congestion: row %d, want 67", s.Row())
	}
	if got := s.Overdue(t0.Add(600 * time.Millisecond)); got != 67 {
		t.Errorf("190 ms after a feedback that came: row %d, want 67", got)
	}
}
