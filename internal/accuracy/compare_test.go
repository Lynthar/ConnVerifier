//go:build accuracy && linux

package accuracy

import (
	"fmt"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/compare"
	"github.com/Lynthar/ConnVerifier/internal/probe/baseline"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/verdict"
)

// TestCompareTimesOfDay runs checks over the lab path shaped two ways, one shape
// standing for weekday evenings and the other for afternoons, by the start times
// given to the results. A slower, longer evening path is worse at peak hours in
// download and round trip; the same path at both times (the evening runs idle only)
// shows no difference.
func TestCompareTimesOfDay(t *testing.T) {
	l := newLab(t)
	// A load phase needs some seconds to settle; one cut short gives only a lower bound,
	// which the comparison leaves out.
	args := []string{"-only", baseline.UDPID + "," + load.TCPID, "-duration", "5s", "-load-time", "15s"}
	idleOnly := []string{"-only", baseline.UDPID, "-duration", "5s"}
	zone := time.FixedZone("UTC+8", 8*3600)
	place := func(r result.Run, at time.Time) result.Run {
		_, offset := at.Zone()
		r.Started, r.UTCOffsetS, r.RunID = at.UTC(), &offset, fmt.Sprint(at.Unix())
		return r
	}
	evening := func(i int) time.Time {
		return time.Date(2026, 12, 14+i%5, 20, 30, 0, 0, zone).AddDate(0, 0, 7*(i/5))
	}
	afternoon := func(i int) time.Time { return evening(i).Add(-6 * time.Hour) }
	slow := func() {
		l.shape(false, "50ms", "40mbit", "50ms", true)
		l.shape(true, "50ms", "40mbit", "50ms", true)
	}
	var slowEvenings, fastAfternoons, fastEvenings []result.Run
	for i := range 6 { // the shapes alternate, so that nothing else drifts with one of them
		slow()
		r, _ := l.startCheck(args)()
		slowEvenings = append(slowEvenings, place(r, evening(i)))
		l.fast("")
		r, _ = l.startCheck(args)()
		fastAfternoons = append(fastAfternoons, place(r, afternoon(i)))
		r, _ = l.startCheck(idleOnly)()
		fastEvenings = append(fastEvenings, place(r, evening(i).Add(time.Hour)))
	}

	rows := func(name string, runs []result.Run) map[string]compare.Row {
		v := compare.Build(runs, compare.Options{})
		if len(v.Paths) != 1 {
			t.Fatalf("%s: %d paths", name, len(v.Paths))
		}
		out := map[string]compare.Row{}
		for _, r := range v.Paths[0].Rows {
			key := r.Condition + " " + r.Quantity + " " + r.Check + " " + r.Metric
			out[key] = r
			t.Logf("%s: %s: peak %v (%d), other %v (%d), p %v, adjusted %v, %s", name, key,
				shown(r.Peak.Median), r.Peak.Runs, shown(r.Other.Median), r.Other.Runs, shown(r.P), shown(r.Adjusted), r.Verdict)
		}
		t.Logf("%s: left out %+v", name, v.Paths[0].Left)
		return out
	}

	shaped := rows("slow evenings", append(slowEvenings, fastAfternoons...))
	for _, key := range []string{
		verdict.Idle + " " + verdict.RoundTrip + " " + baseline.UDPID + " rtt.p95",
		verdict.Idle + " " + verdict.Download + " " + load.TCPID + " download.goodput",
	} {
		if r, ok := shaped[key]; !ok || r.Verdict != compare.Worse {
			t.Errorf("slow evenings, %s: %+v, want worse", key, r)
		}
	}
	for key, r := range rows("same path", append(fastEvenings, fastAfternoons...)) {
		if r.Verdict == compare.Worse || r.Verdict == compare.Better {
			t.Errorf("the same path at both times, %s: %s", key, r.Verdict)
		}
	}
}

func shown(v *float64) string {
	if v == nil {
		return "-"
	}
	return fmt.Sprint(*v)
}
