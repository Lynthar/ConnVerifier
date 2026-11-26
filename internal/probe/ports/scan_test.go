package ports

import (
	"context"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"time"
)

// fakeProber answers from a table: blocked ports always fail as given, lost drops
// a port's first attempts, and down makes everything fail, control port included,
// as a router whose table is full would.
type fakeProber struct {
	control uint16
	blocked map[uint16]class
	lost    func(port uint16, try int) bool
	down    func(time.Time) bool
	life    time.Duration

	mu    sync.Mutex
	tries map[uint16]int
}

func (f *fakeProber) try(_ context.Context, port uint16, _ int) attempt {
	if f.down != nil && f.down(time.Now()) {
		return attempt{class: noAnswer}
	}
	if port == f.control {
		return attempt{class: open}
	}
	f.mu.Lock()
	f.tries[port]++
	n := f.tries[port]
	f.mu.Unlock()
	if c, ok := f.blocked[port]; ok {
		return attempt{class: c}
	}
	if f.lost != nil && f.lost(port, n) {
		return attempt{class: noAnswer}
	}
	return attempt{class: open}
}

func (f *fakeProber) lifetime(class) time.Duration { return f.life }
func (f *fakeProber) maxLifetime() time.Duration   { return f.life }
func (f *fakeProber) lateOpen() []uint16           { return nil }

func fastTiming() scanConfig {
	return scanConfig{
		rate: 5000, states: 1 << 20, slots: 4, control: 10 * time.Millisecond, passGap: 20 * time.Millisecond,
		minPasses: 2, maxPasses: 5, maxPaused: 2 * time.Second, maxPauses: 5, maxInFlight: 2000,
	}
}

func portsFrom(lo, hi int) []uint16 {
	var ps []uint16
	for p := lo; p <= hi; p++ {
		ps = append(ps, uint16(p))
	}
	return ps
}

func scanWith(t *testing.T, f *fakeProber, ports []uint16, cfg scanConfig) scanResult {
	t.Helper()
	if f.tries == nil {
		f.tries = make(map[uint16]int)
	}
	if f.control == 0 {
		f.control = 7445
	}
	return newScanner(f, f.control, ports, cfg, newLiveStates(), rand.New(rand.NewPCG(1, 2))).run(context.Background())
}

func classesOf(r scanResult) map[class][]uint16 {
	out := map[class][]uint16{}
	for _, p := range r.tested {
		out[r.best[p]] = append(out[r.best[p]], p)
	}
	return out
}

// A lost probe is tried again on the next pass; passes go on while one still
// reaches new ports, so ports lost twice in a row end up open too.
func TestScanRetriesLossAway(t *testing.T) {
	f := &fakeProber{
		blocked: map[uint16]class{25: noAnswer, 445: refused},
		lost:    func(p uint16, n int) bool { return n == 1 && p%10 == 0 || n == 2 && p%50 == 0 },
	}
	r := scanWith(t, f, portsFrom(1, 1000), fastTiming())
	got := classesOf(r)
	if !slices.Equal(got[noAnswer], []uint16{25}) || !slices.Equal(got[refused], []uint16{445}) || len(got[open]) != 998 {
		t.Fatalf("no answer %v, refused %v, open %d", got[noAnswer], got[refused], len(got[open]))
	}
	if r.passes != 4 { // lost once, lost twice, then a pass that reaches nothing new
		t.Fatalf("passes %d, want 4", r.passes)
	}
	if f.tries[100] != 3 || f.tries[25] != 4 {
		t.Fatalf("tries: port 100 %d, port 25 %d", f.tries[100], f.tries[25])
	}
}

func TestScanStopsAfterTwoPassesWhenNothingChanges(t *testing.T) {
	f := &fakeProber{blocked: map[uint16]class{80: intercepted, 81: noAnswer}}
	r := scanWith(t, f, portsFrom(1, 200), fastTiming())
	if r.passes != 2 || r.best[80] != intercepted || r.best[81] != noAnswer || r.best[82] != open {
		t.Fatalf("passes %d, 80 %v, 81 %v, 82 %v", r.passes, r.best[80], r.best[81], r.best[82])
	}
	f = &fakeProber{}
	if r := scanWith(t, f, portsFrom(1, 200), fastTiming()); r.passes != 1 {
		t.Fatalf("every port open, yet %d passes", r.passes)
	}
}

// When the control port stops answering the scan pauses and halves its pace;
// attempts sent while it was down are repeated, so the outage leaves no false
// result behind.
func TestGuardVoidsWhatAPauseCovers(t *testing.T) {
	start := time.Now()
	f := &fakeProber{down: func(now time.Time) bool {
		d := now.Sub(start)
		return d > 150*time.Millisecond && d < 400*time.Millisecond
	}}
	cfg := fastTiming()
	cfg.rate = 2000
	r := scanWith(t, f, portsFrom(1, 3000), cfg)
	if r.pauses < 1 || r.aborted {
		t.Fatalf("pauses %d aborted %v", r.pauses, r.aborted)
	}
	if got := classesOf(r); len(got[open]) != 3000 {
		t.Fatalf("not open after the outage: %d", 3000-len(got[open]))
	}
	if r.rate != cfg.rate>>r.pauses {
		t.Fatalf("rate %d after %d pauses, want %d", r.rate, r.pauses, cfg.rate>>r.pauses)
	}
}

func TestGuardGivesUp(t *testing.T) {
	start := time.Now()
	f := &fakeProber{down: func(now time.Time) bool { return now.Sub(start) > 100*time.Millisecond }}
	cfg := fastTiming()
	cfg.rate = 1000
	r := scanWith(t, f, portsFrom(1, 5000), cfg)
	if !r.aborted {
		t.Fatal("scan went on while the control port was down")
	}
	got := classesOf(r)
	if len(got[untried])+len(got[open]) != 5000 {
		t.Fatalf("an attempt from the outage counted: no answer %d", len(got[noAnswer]))
	}
}

// The states budget paces the scan: with room for 20 states that last a second,
// 60 probes take a couple of seconds whatever the rate.
func TestStatesBudgetPaces(t *testing.T) {
	f := &fakeProber{life: time.Second}
	cfg := fastTiming()
	cfg.states = 20
	start := time.Now()
	scanWith(t, f, portsFrom(1, 60), cfg)
	if d := time.Since(start); d < 1500*time.Millisecond || d > 8*time.Second {
		t.Fatalf("60 probes with 20 states of 1 s took %v", d)
	}
}

func TestLiveStates(t *testing.T) {
	l := newLiveStates()
	now := time.Unix(1000, 0)
	k := l.add(now.Add(2 * time.Second))
	l.add(now.Add(10 * time.Second))
	if l.live(now) != 2 {
		t.Fatal("two states not counted")
	}
	l.move(k, now) // resolved: its state ends now
	if n := l.live(now.Add(1500 * time.Millisecond)); n != 1 {
		t.Fatalf("live %d after the first expired", n)
	}
	if n := l.live(now.Add(20 * time.Second)); n != 0 {
		t.Fatalf("live %d after both expired", n)
	}
}
