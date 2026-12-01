package load

import (
	"math"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

func TestStable(t *testing.T) {
	for _, tt := range []struct {
		name string
		v    []float64
		want bool
	}{
		{"too few", []float64{100, 100, 100}, false},
		{"flat", []float64{1, 100, 100, 100, 100}, true},
		{"within 5%", []float64{96, 100, 104, 100}, true}, // σ = 2.83
		{"still rising", []float64{70, 80, 90, 100}, false},
		{"only the last four count", []float64{10, 1000, 100, 100, 100, 100}, true},
	} {
		if got := stable(tt.v); got != tt.want {
			t.Errorf("%s: stable(%v) = %v", tt.name, tt.v, got)
		}
	}
}

// spanOf replays the interval loop over per-second goodputs in Mbit/s and returns
// the phase value in Mbit/s and whether it was still steady at the end.
func spanOf(t *testing.T, mbps ...float64) (float64, bool) {
	t.Helper()
	var series []int64
	var ma []float64
	first := -1
	for _, x := range mbps {
		series = append(series, int64(x*1e6/8))
		if k := len(series); k >= mad {
			var sum int64
			for _, b := range series[k-mad:] {
				sum += b
			}
			ma = append(ma, float64(sum)*8/mad)
		}
		if first < 0 && stable(ma) {
			first = settledFrom(len(series))
		}
	}
	if first < 0 {
		t.Fatal("never settled")
	}
	bps, steady := spanGoodput(series, ma, first, 1, time.Second)
	return bps / 1e6, steady
}

// The phase value is the mean from the moving average that settled goodput (counting the
// ramp's tail gave 9.58 on the first), or of the last seven intervals if it settled again
// apart; loss and overflow are 10 Mbit/s uplinks with a 2 s queue, the fall one loaded by downloads.
func TestSpanGoodput(t *testing.T) {
	for _, tt := range []struct {
		name     string
		mbps     []float64
		lo, hi   float64
		steadyAt bool
	}{
		{"flat", []float64{10, 10, 10, 10, 10, 10, 10, 10, 10}, 10, 10, true},
		{"the ramp's tail stays out", []float64{2, 5, 7.5, 9, 9.6, 9.8, 9.9, 10, 10, 10, 10, 10}, 9.97, 10, true},
		{"1% loss", []float64{8.39, 8.40, 10.35, 8.78, 8.78, 9.30, 8.92, 9.04, 9.18, 9.04, 8.39, 10.09, 8.65, 8.25, 9.18, 9.83, 9.18, 9.44, 8.13, 10.62}, 9.12, 9.13, true},
		{"overflowing queue", []float64{8.39, 9.45, 9.04, 9.43, 8.66, 9.31, 8.77, 9.44, 9.56, 9.70, 9.17, 8.65, 9.57, 9.43, 3.41, 0.39, 10.75, 9.69, 6.95, 2.23}, 7.85, 7.86, false},
		{"still rising after it settled", []float64{10, 10, 10, 10, 10, 10, 10, 10.3, 10.6, 10.9, 11.2, 11.5, 11.8, 12.1}, 11.19, 11.21, true},
		{"falling as the other direction loads", []float64{6.0, 7.5, 8.3, 8.5, 8.6, 8.5, 8.4, 8.2, 7.9, 7.6, 7.3, 7.0, 6.8, 6.6, 6.5, 6.4, 6.4, 6.5, 6.4, 6.4}, 6.45, 6.46, true},
	} {
		got, steady := spanOf(t, tt.mbps...)
		if got < tt.lo || got > tt.hi || steady != tt.steadyAt {
			t.Errorf("%s: %.3f Mbit/s steady %v; want [%v, %v] steady %v", tt.name, got, steady, tt.lo, tt.hi, tt.steadyAt)
		}
	}
}

// A goodput that never settled: the latest moving average once there is one;
// before that, everything delivered over the whole phase, the last interval's
// tail included, so intervals that happened to count nothing do not read as zero.
func TestPhaseGoodputUnsettled(t *testing.T) {
	start := time.Unix(1000, 0)
	for _, tt := range []struct {
		name    string
		d       *direction
		elapsed time.Duration
		want    float64
	}{
		{"within the first interval", &direction{atEnd: 1_250_000}, 500 * time.Millisecond, 20e6},
		{"two intervals that counted nothing, then a burst", &direction{series: []int64{0, 0}, atEnd: 3_000_000}, 2500 * time.Millisecond, 9.6e6},
		{"a full window", &direction{series: []int64{1e6, 1e6, 1e6, 1e6, 2e6}, ma: []float64{8e6, 10e6}, atEnd: 9e6}, 5500 * time.Millisecond, 10e6},
	} {
		tt.d.payload, tt.d.started = 1, start
		got, steady := tt.d.phaseGoodput(start.Add(tt.elapsed), time.Second)
		if math.Abs(got-tt.want) > 1 || steady {
			t.Errorf("%s: %.0f bit/s steady %v, want %.0f", tt.name, got, steady, tt.want)
		}
	}
}

func ms(v ...int) []time.Duration {
	var d []time.Duration
	for _, x := range v {
		d = append(d, time.Duration(x)*time.Millisecond)
	}
	return d
}

// The trimmed mean drops the worst 5%: of 20 samples it keeps 19.
func TestTrimmedMean(t *testing.T) {
	d := ms(10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 1000)
	if m, ok := trimmedMean(d); !ok || m != 10 {
		t.Fatalf("trimmedMean = %v, %v; want 10 with the outlier dropped", m, ok)
	}
	if m, _ := trimmedMean(ms(20)); m != 20 {
		t.Fatalf("one sample: %v", m)
	}
	if _, ok := trimmedMean(nil); ok {
		t.Fatal("no samples gave a mean")
	}
}

// §5.3.1.1 worked through: foreign round trips 30, 30 and 60 ms average 40 ms,
// 1500 RPM; loaded 100 ms, 600 RPM; responsiveness their mean, 1050.
func TestRPM(t *testing.T) {
	f := []foreignProbe{{tcp: 30 * time.Millisecond, tls: 30 * time.Millisecond, http: 60 * time.Millisecond}}
	s := []selfProbe{{http: 100 * time.Millisecond}}
	r := rpmOf(f, s, false)
	if !r.ok || math.Abs(r.foreign-1500) > 1e-9 || math.Abs(r.loaded-600) > 1e-9 || math.Abs(r.rpm-1050) > 1e-9 || r.samples != 2 {
		t.Fatalf("rpmOf = %+v", r)
	}
	if rpmOf(f, nil, false).ok || rpmOf(nil, s, false).ok {
		t.Fatal("RPM from one kind of probe only")
	}
}

// Over QUIC the handshake and the exchange weigh half each: 40 and 60 ms average
// 50 ms, 1200 RPM; with the same loaded 600, responsiveness 900.
func TestRPMQUIC(t *testing.T) {
	f := []foreignProbe{{quic: 40 * time.Millisecond, http: 60 * time.Millisecond}}
	s := []selfProbe{{http: 100 * time.Millisecond}}
	r := rpmOf(f, s, true)
	if !r.ok || math.Abs(r.foreign-1200) > 1e-9 || math.Abs(r.loaded-600) > 1e-9 || math.Abs(r.rpm-900) > 1e-9 {
		t.Fatalf("rpmOf = %+v", r)
	}
}

func TestConfidence(t *testing.T) {
	for _, tt := range []struct {
		intervals int
		settled   bool
		want      int
	}{{3, false, result.Low}, {4, false, result.Medium}, {9, true, result.High}} {
		if got := confidence(tt.intervals, tt.settled); got != tt.want {
			t.Errorf("confidence(%d, %v) = %d, want %d", tt.intervals, tt.settled, got, tt.want)
		}
	}
}

// The queue counts as drained when the median recent round trip is within 10 ms
// or 20% of idle, whichever is more, judged on at least three replies.
func TestDrainedTo(t *testing.T) {
	for _, tt := range []struct {
		recent []time.Duration
		ref    time.Duration
		want   bool
	}{
		{ms(30, 31, 32), 25 * time.Millisecond, true},  // within 10 ms
		{ms(30, 36, 40), 25 * time.Millisecond, false}, // median 36: 11 ms above
		{ms(115, 118, 500), 100 * time.Millisecond, true},
		{ms(115, 125, 130), 100 * time.Millisecond, false}, // 20% of 100 ms is 20
		{ms(20, 20), 25 * time.Millisecond, false},         // too few replies
	} {
		if got := drainedTo(tt.recent, tt.ref); got != tt.want {
			t.Errorf("drainedTo(%v, %v) = %v", tt.recent, tt.ref, got)
		}
	}
}
