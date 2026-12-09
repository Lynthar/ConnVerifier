package stability

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

var epoch = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func at(seconds int) time.Time { return epoch.Add(time.Duration(seconds) * time.Second) }

func sample(index, sent, received, ms int) window {
	rtt := make([]time.Duration, received)
	for i := range rtt {
		rtt[i] = time.Duration(ms) * time.Millisecond
	}
	return window{start: at(10 * index), end: at(10*index + 10), mature: true, sent: uint64(sent), rtt: rtt}
}

func metric(t *testing.T, c result.Check, id string) result.Metric {
	t.Helper()
	for _, m := range c.Metrics {
		if m.ID == id {
			return m
		}
	}
	t.Fatalf("missing metric %s", id)
	return result.Metric{}
}

func wantValue(t *testing.T, c result.Check, id string, want float64) {
	t.Helper()
	if m := metric(t, c, id); m.Value == nil || *m.Value != want {
		t.Errorf("%s = %+v, want %g", id, m, want)
	}
}

func TestStatusRules(t *testing.T) {
	for _, tt := range []struct {
		name      string
		invalidMS int
		kinds     []string
		want      result.Status
		keys      []string
	}{
		{"0 no session", 0, nil, result.Error, []string{"session.error.node_unreachable"}},
		{"1 invalid exceeds half, even with a drop", 5001, []string{drop}, result.Invalid, []string{"stability.warning.invalid"}},
		{"2 adverse events", 5000, []string{loss, drop, unreachable, latency, loss, route}, result.Warn,
			[]string{"stability.inference.unreachable", "stability.inference.drop", "stability.inference.loss", "stability.inference.latency"}},
		{"3 address and route only", 0, []string{address, route}, result.Pass, []string{"stability.inference.changes"}},
		{"3 quiet, exactly half invalid", 5000, nil, result.Pass, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := result.Check{ID: ID}
			tl := timeline{}
			for i, kind := range tt.kinds {
				e := result.Event{At: at(i), Kind: kind}
				if kind == drop {
					e.Params = map[string]any{"bucket": "closed"}
				}
				if kind == loss {
					e.DurationMs = int64(1000 + i)
				}
				tl.add(e)
			}
			var msgs []result.Message
			if tt.want == result.Error {
				nodeclient.Failed(&c, &nodeclient.Error{Kind: nodeclient.KindUnreachable, Err: errors.New("offline")})
				msgs = []result.Message{*c.Error}
			} else {
				tl.windows = []window{{start: epoch, end: epoch.Add(time.Duration(tt.invalidMS) * time.Millisecond), invalid: true}}
				tl.check(&c, 10*time.Second, 2)
				msgs = slices.Concat(c.Warnings, c.Inferences)
				wantValue(t, c, "events", float64(len(tt.kinds)))
				wantValue(t, c, "address.queries.failed", 2)
			}
			var keys []string
			for _, m := range msgs {
				keys = append(keys, m.Key)
				if m.Key == "stability.inference.loss" && (m.Params["count"] != uint64(2) || m.Params["longest_ms"] != int64(1004)) {
					t.Errorf("loss inference: %+v", m)
				}
			}
			if c.Status != tt.want || !slices.Equal(keys, tt.keys) {
				t.Fatalf("%s %v, want %s %v", c.Status, keys, tt.want, tt.keys)
			}
		})
	}
}

func TestDebounce(t *testing.T) {
	for _, tt := range []struct {
		name, sequence, kind string
		start, end           int
		open                 bool
		peak                 float64
	}{
		{"one spike", ".x...", "", 0, 0, false, 0},
		{"one of three", "x..x..", "", 0, 0, false, 0},
		{"two of three enter and leave", ".x.xx.x.", loss, 10, 50, false, 10},
		{"overlapping groups of three", "x.x.", loss, 0, 10, false, 10},
		{"invalid windows cast no vote", "xIIx.I.", loss, 0, 40, false, 10},
		{"hysteresis keeps the interval open", "xx---", loss, 0, 50, true, 10},
		{"one unreachable event, no loss event", ".UUU..", unreachable, 10, 40, false, 0},
		{"partial loss inside a backdated outage", "UxUU", unreachable, 0, 40, true, 0},
		{"no sends cannot start an outage", "000", "", 0, 0, false, 0},
		{"no sends cannot end an outage", "UU00", unreachable, 0, 40, true, 0},
		{"invalid window is not recovery", "UUII", unreachable, 0, 40, true, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tl := timeline{baselineSpan: 2 * time.Minute}
			for i, ch := range tt.sequence {
				sent, received := 100, 100
				switch ch {
				case 'U':
					received = 0
				case 'x':
					received = 90
				case '-':
					received = 99
				case '0':
					sent, received = 0, 0
				}
				w := sample(i, sent, received, 12)
				w.invalid = ch == 'I'
				tl.observe(w)
			}
			tl.finish(at(len(tt.sequence) * 10))
			if tt.kind == "" {
				if len(tl.events) != 0 {
					t.Fatal(tl.events)
				}
				return
			}
			if len(tl.events) != 1 {
				t.Fatalf("got %d events", len(tl.events))
			}
			e := tl.events[0]
			if e.Kind != tt.kind || !e.At.Equal(at(tt.start)) || e.DurationMs != int64((tt.end-tt.start)*1000) || e.Open != tt.open {
				t.Fatalf("wrong timeline: %+v", e)
			}
			if tt.kind == loss && e.Params["peak_pct"] != tt.peak {
				t.Fatal(e.Params)
			}
			if tt.sequence == "UUII" && tl.unreachableTime != 20*time.Second {
				t.Errorf("invalid time counted as unreachable: %s", tl.unreachableTime)
			}
		})
	}
}

func TestBaselineAndLatency(t *testing.T) {
	tl := timeline{baselineSpan: 2 * time.Minute}
	tl.point(result.Event{At: at(15), Kind: drop, Params: map[string]any{"bucket": "closed"}})
	for i := range 14 {
		ms := 60
		if i >= 2 {
			ms = 10
		}
		tl.observe(sample(i, 50, 50, ms))
		if i < 13 && tl.baselineN != 0 {
			t.Fatalf("baseline set in window %d", i)
		}
	}
	if tl.baseline != 10*time.Millisecond || tl.baselineN != 600 {
		t.Fatalf("baseline %s, n=%d", tl.baseline, tl.baselineN)
	}
	for i, ms := range []int{60, 61, 59, 80, 35, 34, 40, 30} {
		tl.observe(sample(14+i, 50, 50, ms))
	}
	tl.finish(at(220))
	if len(tl.events) != 2 {
		t.Fatalf("events %v", tl.events)
	}
	e := tl.events[1]
	if e.Kind != latency || !e.At.Equal(at(150)) || e.DurationMs != 40000 || e.Open ||
		e.Params["peak_ms"] != 80.0 || e.Params["baseline_ms"] != 10.0 {
		t.Fatalf("%+v", e)
	}
}

func TestBaselineWaitsForBackdatedLoss(t *testing.T) {
	tl := timeline{baselineSpan: 20 * time.Second}
	for i, received := range []int{100, 95, 95, 97, 100, 100} {
		ms := 20
		if i >= 4 {
			ms = 8
		}
		tl.observe(sample(i, 100, received, ms))
	}
	if tl.baseline != 8*time.Millisecond || tl.baselineN != 200 || len(tl.events) != 1 ||
		tl.events[0].DurationMs != 30000 {
		t.Fatalf("baseline %s (%d), events %+v", tl.baseline, tl.baselineN, tl.events)
	}
}

func TestBaselineSampleFloorAndLossDenominator(t *testing.T) {
	tl := timeline{baselineSpan: 20 * time.Second}
	tl.observe(sample(0, 49, 49, 99))
	tl.observe(sample(1, 49, 49, 99))
	if tl.baselineN != 0 {
		t.Fatal("baseline with 98 samples")
	}
	w := sample(2, 500, 2, 1000)
	w.invalid = true
	tl.observe(w)
	tl.observe(sample(3, 50, 50, 12))
	tl.observe(sample(4, 52, 50, 13))
	tl.finish(at(50))
	c := result.Check{}
	tl.check(&c, 50*time.Second, 0)
	wantValue(t, c, "windows", 5)
	wantValue(t, c, "invalid.ms", 10000)
	wantValue(t, c, "rtt.baseline", 12)
	wantValue(t, c, "rtt.p99", 99)
	m := metric(t, c, "loss")
	if m.Samples != 200 || m.Low == nil || m.High == nil || *m.Value != 1 || tl.baselineN != 100 {
		t.Fatalf("loss %+v, baseline n=%d", m, tl.baselineN)
	}
}

func TestWindowAndEventCallbacks(t *testing.T) {
	var windows []Window
	var journal []result.Event
	tl := timeline{baselineSpan: time.Minute,
		onWindow: func(w Window) { windows = append(windows, w) },
		onEvent:  func(e result.Event) { journal = append(journal, e) },
	}
	tl.point(result.Event{At: at(10), Kind: drop})
	tl.point(result.Event{At: at(8), Kind: route})
	for i, n := range []int{0, 0, 1, 2, 19, 20} {
		w := sample(i, 20, n, 0)
		for j := range w.rtt {
			w.rtt[j] = time.Duration(n-j) * time.Millisecond
		}
		w.invalid = i == 4
		tl.observe(w)
	}
	tl.finish(at(60))
	if len(windows) != 6 || windows[0].Drops != 0 || windows[1].Drops != 1 || !windows[4].Invalid {
		t.Fatalf("window callbacks: %+v", windows)
	}
	for i, w := range windows {
		if w.Start != at(10*i) || w.End != at(10*(i+1)) || w.Start.Location() != time.UTC || w.Sent != 20 {
			t.Errorf("window %d: %+v", i, w)
		}
		if (w.MinMs != nil) != (w.Received > 0) || (w.MaxMs != nil) != (w.Received > 0) ||
			(w.P50Ms != nil) != (w.Received >= 2) || (w.P95Ms != nil) != (w.Received >= 20) {
			t.Fatalf("window statistics with %d samples: %+v", w.Received, w)
		}
	}
	w := windows[5]
	if *w.MinMs != 1 || *w.P50Ms != 10 || *w.P95Ms != 19 || *w.MaxMs != 20 {
		t.Errorf("unexpected RTTs: %+v", w)
	}
	var outage, losses []result.Event
	for _, e := range journal {
		switch e.Kind {
		case unreachable:
			outage = append(outage, e)
		case loss:
			losses = append(losses, e)
		}
	}
	if journal[0].Kind != drop || journal[1].Kind != route ||
		len(outage) != 2 || outage[0].At != outage[1].At || !outage[0].Open || outage[0].DurationMs != 0 ||
		outage[1].Open || outage[1].DurationMs != 20_000 || outage[1].Params["after_route"] != true {
		t.Fatalf("point and closed interval callbacks: %+v", journal)
	}
	if len(losses) != 2 || losses[0].At != losses[1].At || !losses[1].Open || losses[1].DurationMs != 40_000 {
		t.Fatalf("interval open at shutdown: %+v", losses)
	}
}

func TestAfterRoute(t *testing.T) {
	for _, offset := range []int{-21, -20, 0, 20, 21} {
		tl := timeline{baselineSpan: 2 * time.Minute}
		e := result.Event{At: at(30 + offset), Kind: route}
		if offset <= 0 {
			tl.point(e)
		}
		for i := range 5 {
			received := 50
			if i >= 3 {
				received = 0
			}
			tl.observe(sample(i, 50, received, 5))
		}
		if offset > 0 {
			tl.point(e)
		}
		tl.finish(at(55))
		if len(tl.events) != 2 {
			t.Fatalf("offset %d: expected an outage and a route change, got %v", offset, tl.events)
		}
		for _, ev := range tl.events {
			if ev.Kind == unreachable && (ev.Params["after_route"] == true) != (offset >= -20 && offset <= 20) {
				t.Errorf("offset %d: %+v", offset, ev)
			}
		}
	}
}
