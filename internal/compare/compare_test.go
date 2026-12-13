package compare

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/probe/udpload"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/verdict"
)

// template is a run built from the golden baseline and load checks, judged by the
// real uses, so that the quantities and their bases are the ones a check records.
func template(t *testing.T) result.Run {
	t.Helper()
	var checks []result.Check
	for _, pkg := range []string{"baseline", "load"} {
		data, err := os.ReadFile(filepath.Join("..", "probe", pkg, "testdata", "run.json"))
		if err != nil {
			t.Fatal(err)
		}
		var r result.Run
		if err := json.Unmarshal(data, &r); err != nil {
			t.Fatal(err)
		}
		checks = append(checks, r.Checks...)
	}
	for i := range checks { // a quiet node unless a test says otherwise
		checks[i].Inferences, checks[i].Warnings, checks[i].NotProven = nil, nil, nil
	}
	return result.Run{
		Checks: checks, Uses: verdict.Uses(checks),
		Host: &result.Host{Interfaces: []result.Interface{{Family: "ipv4", Route: result.RouteNode, Kind: "wired"}}},
	}
}

// at copies base as a run started at local time t (with t's offset recorded),
// every component's value set by value.
func at(t *testing.T, base result.Run, n int, local time.Time, value func(c result.Condition, comp result.Component) float64) result.Run {
	t.Helper()
	data, _ := json.Marshal(base)
	var r result.Run
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	_, offset := local.Zone()
	r.RunID, r.Started, r.UTCOffsetS = fmt.Sprintf("run-%d", n), local.UTC(), &offset
	for i := range r.Uses {
		for j := range r.Uses[i].Conditions {
			c := &r.Uses[i].Conditions[j]
			for k := range c.Components {
				comp := &c.Components[k]
				if comp.Value != nil && comp.Status != result.Skip {
					v := value(*c, *comp)
					comp.Value, comp.AtLeast, comp.Upper, comp.Status = &v, false, nil, result.Pass
				}
			}
		}
	}
	return r
}

var singapore = time.FixedZone("UTC+8", 8*3600)

// weekday evenings and afternoons in December 2026: Monday the 14th onward.
func evening(i int) time.Time {
	return time.Date(2026, 12, 14+i%5, 20, 15, 0, 0, singapore).AddDate(0, 0, 7*(i/5))
}
func afternoon(i int) time.Time {
	return time.Date(2026, 12, 14+i%5, 14, 40, 0, 0, singapore).AddDate(0, 0, 7*(i/5))
}

// jitter spreads values of one group a little, the same way for every quantity.
func jitter(i int) float64 { return 1 + 0.01*float64(i%3) }

func rowOf(t *testing.T, p Path, condition, quantity string) Row {
	t.Helper()
	for _, r := range p.Rows {
		if r.Condition == condition && r.Quantity == quantity {
			return r
		}
	}
	t.Fatalf("no %s %s row in %+v", condition, quantity, p.Rows)
	return Row{}
}

func TestPeak(t *testing.T) {
	for _, tc := range []struct {
		at   time.Time
		peak bool
	}{
		{time.Date(2026, 12, 14, 19, 0, 0, 0, singapore), true}, // Monday
		{time.Date(2026, 12, 14, 18, 59, 59, 0, singapore), false},
		{time.Date(2026, 12, 18, 22, 59, 59, 0, singapore), true}, // Friday
		{time.Date(2026, 12, 18, 23, 0, 0, 0, singapore), false},
		{time.Date(2026, 12, 19, 20, 0, 0, 0, singapore), false}, // Saturday
		{time.Date(2026, 12, 20, 21, 0, 0, 0, singapore), false}, // Sunday
	} {
		if got := Peak(tc.at); got != tc.peak {
			t.Errorf("Peak(%v) = %v", tc.at, got)
		}
	}
	offset := 8 * 3600
	r := result.Run{Started: time.Date(2026, 12, 14, 11, 30, 0, 0, time.UTC), UTCOffsetS: &offset}
	if got := LocalStart(r, time.UTC); !Peak(got) || got.Hour() != 19 {
		t.Errorf("a run started 11:30 UTC at UTC+8 starts locally at %v", got)
	}
	r.UTCOffsetS = nil // an older result: the zone given stands in
	if got := LocalStart(r, singapore); got.Hour() != 19 {
		t.Errorf("without an offset: %v", got)
	}
	if got := LocalStart(r, time.UTC); Peak(got) {
		t.Errorf("without an offset, read in UTC: %v counted as peak", got)
	}
}

func TestEveningSlowerHolds(t *testing.T) {
	base := template(t)
	var runs []result.Run
	for i := range 6 {
		runs = append(runs,
			at(t, base, i, evening(i), func(c result.Condition, comp result.Component) float64 {
				switch comp.ID {
				case verdict.Download, verdict.Upload:
					return 300 * jitter(i)
				case verdict.RoundTrip:
					return 90 * jitter(i)
				}
				return 10 * jitter(i)
			}),
			at(t, base, 10+i, afternoon(i), func(c result.Condition, comp result.Component) float64 {
				switch comp.ID {
				case verdict.Download, verdict.Upload:
					return 600 * jitter(i)
				case verdict.RoundTrip:
					return 50 * jitter(i)
				}
				return 10 * jitter(i)
			}))
	}
	v := Build(runs, Options{})
	if len(v.Paths) != 1 {
		t.Fatalf("%d paths: %+v", len(v.Paths), v.Paths)
	}
	p := v.Paths[0]
	if p.Label != "example" || p.Family != "ipv4" || p.Kind != "wired" || p.PeakRuns != 6 || p.OtherRuns != 6 {
		t.Errorf("path %q %s %s, %d peak and %d other runs", p.Label, p.Family, p.Kind, p.PeakRuns, p.OtherRuns)
	}
	down := rowOf(t, p, verdict.Idle, verdict.Download)
	if down.Verdict != Worse || down.Change == nil || *down.Change > -49 || *down.Change < -51 || down.Peak.Runs != 6 {
		t.Errorf("download: %+v", down)
	}
	rtt := rowOf(t, p, verdict.Idle, verdict.RoundTrip)
	if rtt.Verdict != Worse || len(rtt.Lines) == 0 || rtt.Lines[0].Use != verdict.VideoCall ||
		rtt.Lines[0].Other != result.Pass || rtt.Lines[0].Peak != result.Warn {
		t.Errorf("round trip: %+v", rtt)
	}
	loss := rowOf(t, p, verdict.Idle, verdict.Loss)
	if loss.Verdict != Same || loss.Peak.Runs != 6 {
		t.Errorf("loss, the same at both times: %+v", loss)
	}
	for _, r := range p.Rows {
		if r.Adjusted == nil || *r.Adjusted < *r.P {
			t.Errorf("%s %s: p %v, adjusted %v", r.Condition, r.Quantity, r.P, r.Adjusted)
		}
	}
}

func TestEveningBetterHolds(t *testing.T) {
	base := template(t)
	var runs []result.Run
	for i := range 6 {
		runs = append(runs,
			at(t, base, i, evening(i), func(c result.Condition, comp result.Component) float64 { return 20 * jitter(i) }),
			at(t, base, 10+i, afternoon(i), func(c result.Condition, comp result.Component) float64 { return 40 * jitter(i) }))
	}
	p := Build(runs, Options{}).Paths[0]
	if r := rowOf(t, p, verdict.Idle, verdict.RoundTrip); r.Verdict != Better {
		t.Errorf("a lower round trip in the evening: %+v", r)
	}
	if r := rowOf(t, p, verdict.Idle, verdict.Download); r.Verdict != Worse {
		t.Errorf("a lower rate in the evening: %+v", r)
	}
}

func TestTooFewRuns(t *testing.T) {
	base := template(t)
	same := func(c result.Condition, comp result.Component) float64 { return 42 }
	var runs []result.Run
	for i := range 4 {
		runs = append(runs, at(t, base, i, evening(i), same))
	}
	for i := range 5 {
		runs = append(runs, at(t, base, 10+i, afternoon(i), same))
	}
	p := Build(runs, Options{}).Paths[0]
	for _, r := range p.Rows {
		if r.Verdict != TooFew || r.P != nil || r.Needed < MinRuns || r.Peak.Runs != 4 {
			t.Errorf("%s %s: %+v", r.Condition, r.Quantity, r)
		}
	}
	// Five each are tested, but among this many quantities even two groups entirely
	// apart cannot show a difference after the correction.
	runs = append(runs, at(t, base, 4, evening(4), same))
	p = Build(runs, Options{}).Paths[0]
	r := rowOf(t, p, verdict.Idle, verdict.Loss)
	if r.P == nil || r.Verdict != TooFew || r.Needed != 6 {
		t.Errorf("five runs each, %d quantities: %+v", len(p.Rows), r)
	}
}

func TestLeftOut(t *testing.T) {
	base := template(t)
	value := func(c result.Condition, comp result.Component) float64 { return 42 }
	var runs []result.Run
	for i := range 6 {
		runs = append(runs, at(t, base, i, evening(i), value), at(t, base, 10+i, afternoon(i), value))
	}
	bound := at(t, base, 20, evening(20), value)
	for i := range bound.Uses {
		for j := range bound.Uses[i].Conditions {
			for k := range bound.Uses[i].Conditions[j].Components {
				if c := &bound.Uses[i].Conditions[j].Components[k]; c.ID == verdict.Download {
					c.AtLeast = true
				}
			}
		}
	}
	busy := at(t, base, 21, evening(21), value)
	for i := range busy.Checks {
		if busy.Checks[i].Node != nil && busy.Checks[i].Node.LoadStart != nil {
			busy.Checks[i].Node.LoadStart.Sessions = 2
		}
	}
	behind := at(t, base, 22, evening(22), value)
	for i := range behind.Checks {
		behind.Checks[i].Warnings = append(behind.Checks[i].Warnings, result.Message{Key: nodeLimited[0]})
	}
	older := at(t, base, 23, evening(0).AddDate(0, 0, -7), value)
	for i := range older.Checks {
		older.Checks[i].MethodVersion--
	}
	cut := at(t, base, 24, evening(24), value)
	cut.Interrupted = true
	shared := at(t, base, 25, evening(25), value)
	shared.Shared = true
	p := Build(append(runs, bound, busy, behind, older, cut, shared), Options{}).Paths[0]
	if p.Left.LowerBound == 0 || p.Left.NodeBusy == 0 || p.Left.Version == 0 {
		t.Errorf("left out %+v", p.Left)
	}
	if r := rowOf(t, p, verdict.Idle, verdict.Download); r.Peak.Runs != 6 {
		t.Errorf("download counted %d evening runs, want the six plain ones", r.Peak.Runs)
	}
	if r := rowOf(t, p, verdict.Idle, verdict.Loss); r.Peak.Runs != 9 {
		t.Errorf("loss counted %d evening runs: the bound and the busy node leave it alone, the older method does not", r.Peak.Runs)
	}
}

func TestPathsApart(t *testing.T) {
	base := template(t)
	value := func(c result.Condition, comp result.Component) float64 { return 42 }
	wired := at(t, base, 1, evening(1), value)
	wifi := at(t, base, 2, evening(2), value)
	wifi.Host.Interfaces[0].Kind = "wifi"
	old := at(t, base, 3, afternoon(0).AddDate(0, -2, 0), value)
	v := Build([]result.Run{wired, wifi, old}, Options{})
	if len(v.Paths) != 2 || v.Paths[0].Kind != "wifi" || v.Paths[1].Kind != "wired" {
		t.Fatalf("paths %+v", v.Paths)
	}
	if v := Build([]result.Run{wired, wifi, old}, Options{Since: afternoon(0).AddDate(0, -1, 0)}); v.Paths[1].PeakRuns+v.Paths[1].OtherRuns != 1 {
		t.Errorf("since a month ago: %+v", v.Paths[1])
	}
	for _, o := range []Options{{Node: "example"}, {Node: "192.0.2.10"}, {Family: "ipv4"}} {
		if v := Build([]result.Run{wired}, o); len(v.Paths) != 1 {
			t.Errorf("%+v selects %d paths", o, len(v.Paths))
		}
	}
	for _, o := range []Options{{Node: "other"}, {Family: "ipv6"}} {
		if v := Build([]result.Run{wired}, o); len(v.Paths) != 0 {
			t.Errorf("%+v selects %d paths", o, len(v.Paths))
		}
	}
	if v := Build(nil, Options{}); v.Paths == nil || v.MethodVersion != MethodVersion {
		t.Errorf("no runs: %+v", v)
	}
}

func TestOpenDownloadsLeftOut(t *testing.T) {
	r := at(t, template(t), 1, evening(1), func(result.Condition, result.Component) float64 { return 42 })
	for i := range r.Uses {
		r.Uses[i].SourceClass = "mlab"
	}
	if v := Build([]result.Run{r}, Options{}); len(v.Paths) != 0 {
		t.Errorf("a download from an open server compared: %+v", v.Paths)
	}
}

func TestJudge(t *testing.T) {
	lower := [2]float64{70, 200} // a round trip: good at or under 70, bad over 200
	higher := [2]float64{100, 10}
	for _, tc := range []struct {
		v    float64
		l    [2]float64
		want result.Status
	}{
		{70, lower, result.Pass}, {71, lower, result.Warn}, {200, lower, result.Warn}, {201, lower, result.Fail},
		{100, higher, result.Pass}, {99, higher, result.Warn}, {10, higher, result.Warn}, {9, higher, result.Fail},
	} {
		if got := judge(tc.v, tc.l); got != tc.want {
			t.Errorf("judge(%v, %v) = %s, want %s", tc.v, tc.l, got, tc.want)
		}
	}
}

func TestWithoutPhase(t *testing.T) {
	for in, want := range map[string]string{
		"upload.udp.rtt.p95":     "udp.rtt.p95",
		"bidirectional.udp.loss": "udp.loss",
		"download.goodput":       "download.goodput",
		"rtt.p95":                "rtt.p95",
		"download.udp.rtt.p99":   "udp.rtt.p99",
	} {
		if got := withoutPhase(in); got != want {
			t.Errorf("withoutPhase(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNodeLimitedKeysExist(t *testing.T) {
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range nodeLimited {
			if !cat.Has(key) {
				t.Errorf("%s: no %s", lang, key)
			}
		}
	}
}

func TestLoadedFromEitherLoad(t *testing.T) {
	base := template(t)
	value := func(result.Condition, result.Component) float64 { return 42 }
	var runs []result.Run
	for i := range 6 {
		r := at(t, base, i, evening(i), value)
		if i%2 == 0 { // the worst phase came from the QUIC load this time
			for j := range r.Uses {
				for k := range r.Uses[j].Conditions {
					c := &r.Uses[j].Conditions[k]
					if c.ID != verdict.Loaded {
						continue
					}
					c.Check = load.QUICID
					for m := range c.Components {
						c.Components[m].Basis[0].Check = load.QUICID
					}
				}
			}
		}
		runs = append(runs, r)
	}
	p := Build(runs, Options{}).Paths[0]
	if r := rowOf(t, p, verdict.Loaded, verdict.Loss); r.Peak.Runs != 6 || r.Check != "" {
		t.Errorf("loaded loss from both loads: %+v", r)
	}
}

func TestIdentifiersAreVerdicts(t *testing.T) {
	for got, want := range map[string]string{
		Idle: verdict.Idle, Loaded: verdict.Loaded, Loss: verdict.Loss, RoundTrip: verdict.RoundTrip,
		ExcessDelay: verdict.ExcessDelay, Download: verdict.Download, Upload: verdict.Upload,
		tcpLoad: load.TCPID, quicLoad: load.QUICID, udpLoad: udpload.ID,
	} {
		if got != want {
			t.Errorf("%q, verdict or the check says %q", got, want)
		}
	}
	if !slices.Equal(compared, []string{verdict.VideoCall, verdict.Gaming, verdict.BulkDownload}) {
		t.Errorf("compared uses %q", compared)
	}
}
