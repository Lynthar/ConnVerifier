//go:build accuracy && linux

package accuracy

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/verdict"
)

// condition returns one use's answer under one condition on the lab's path, and
// logs every quantity it was read from.
func condition(t *testing.T, run result.Run, use, cond string) result.Condition {
	t.Helper()
	for _, u := range run.Uses {
		if u.ID != use {
			continue
		}
		for _, c := range u.Conditions {
			if c.ID != cond {
				continue
			}
			t.Logf("%s %s: %s %s %s", use, cond, c.Status, c.Check, c.Phase)
			for _, x := range c.Components {
				v := "-"
				if x.Value != nil {
					v = strconvFloat(*x.Value)
				}
				t.Logf("    %s %s %s (good %v, bad %v)", x.ID, x.Status, v, x.Good, x.Bad)
			}
			return c
		}
	}
	t.Fatalf("no %s %s in the result's uses", use, cond)
	return result.Condition{}
}

func strconvFloat(v float64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// expectUses fails unless each use named ends in want under cond.
func expectUses(t *testing.T, run result.Run, cond string, want result.Status, uses ...string) {
	t.Helper()
	for _, u := range uses {
		if got := condition(t, run, u, cond).Status; got != want {
			t.Errorf("%s %s: %s, want %s", u, cond, got, want)
		}
	}
}

// fast is a 200 Mbit/s path of 20 ms round trip with a short flow-queued queue:
// nothing on it holds any use back. extra goes into each direction's netem.
func (l *lab) fast(extra string) {
	l.shape(false, "10ms "+extra, "200mbit", "50ms", true)
	l.shape(true, "10ms "+extra, "200mbit", "50ms", true)
}

// U1: a clean fast path — every use works with the line idle, and none fails
// with it loaded.
func TestU1Clean(t *testing.T) {
	l := newLab(t)
	l.fast("")
	run, _ := l.run([]string{"-duration", "20s"})
	expectUses(t, run, verdict.Idle, result.Pass, verdict.VideoCall, verdict.Gaming, verdict.BulkDownload)
	for _, u := range []string{verdict.VideoCall, verdict.Gaming} {
		if c := condition(t, run, u, verdict.Loaded); c.Status == result.Fail {
			t.Errorf("%s fails with a flow-queued path loaded", u)
		}
	}
}

// U2: 0.75% loss each way, about 1.5% of round trips: between both uses' lines.
// A hundred seconds of probes keeps the count clear of either line.
func TestU2LossBetweenTheLines(t *testing.T) {
	l := newLab(t)
	l.fast("loss 0.75%")
	run, _ := l.run([]string{"-duration", "100s"})
	expectUses(t, run, verdict.Idle, result.Warn, verdict.VideoCall, verdict.Gaming)
}

// U3: 3% loss each way, about 6% of round trips: past both bad lines.
func TestU3LossPastTheBadLines(t *testing.T) {
	l := newLab(t)
	l.fast("loss 3%")
	run, _ := l.run(append([]string{"-duration", "20s"}, baselineOnly...))
	expectUses(t, run, verdict.Idle, result.Fail, verdict.VideoCall, verdict.Gaming)
}

// U4: a 20 Mbit/s uplink with half a second of queue: fine idle, failing loaded,
// and the answer names the upload phase, the first that fills that queue.
func TestU4BloatedUplink(t *testing.T) {
	l := newLab(t)
	l.shape(false, "10ms", "200mbit", "50ms", true)
	l.shape(true, "10ms", "20mbit", "500ms", false)
	run, _ := l.run([]string{"-duration", "20s"})
	expectUses(t, run, verdict.Idle, result.Pass, verdict.VideoCall, verdict.Gaming)
	for _, u := range []string{verdict.VideoCall, verdict.Gaming} {
		c := condition(t, run, u, verdict.Loaded)
		if c.Status != result.Fail || c.Check != load.TCPID || c.Phase != "upload" {
			t.Errorf("%s loaded: %s from %s %s, want FAIL from the TCP load's upload phase", u, c.Status, c.Check, c.Phase)
		}
	}
}

// U5: a 50 Mbit/s downlink is between the download lines, a 5 Mbit/s one past the
// bad line.
func TestU5DownloadRate(t *testing.T) {
	for _, tc := range []struct {
		rate string
		want result.Status
	}{{"50mbit", result.Warn}, {"5mbit", result.Fail}} {
		l := newLab(t)
		l.shape(false, "10ms", tc.rate, "50ms", true)
		l.shape(true, "10ms", "200mbit", "50ms", true)
		run, _ := l.run([]string{"-only", load.TCPID})
		if got := condition(t, run, verdict.BulkDownload, verdict.Idle).Status; got != tc.want {
			t.Errorf("large download at %s: %s, want %s", tc.rate, got, tc.want)
		}
	}
}

// U6: with no invite there is no node path: no uses, and a note that says so.
func TestU6NoNode(t *testing.T) {
	newLab(t)
	home := t.TempDir()
	cmd := exec.Command("ip", "netns", "exec", clientNS, bin, "check", "-format", "json", "-no-save")
	cmd.Env = append(slices.DeleteFunc(os.Environ(), func(kv string) bool { return bytes.HasPrefix([]byte(kv), []byte("CONNVERIFIER_NODE=")) }),
		"HOME="+home, "XDG_CONFIG_HOME="+home)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("check without a node: %v", err)
	}
	var run result.Run
	if err := json.Unmarshal(out, &run); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	noted := slices.ContainsFunc(run.Notes, func(m result.Message) bool { return m.Key == "note.no_node" })
	if len(run.Uses) != 0 || !noted {
		t.Errorf("uses %v, notes %v; want no uses and the note that nothing was measured against a node", run.Uses, run.Notes)
	}
}

// U7: 100 ms of round trip is between both uses' round-trip lines, 250 ms past
// the bad ones — by the node's distance alone, on an otherwise clean path.
func TestU7Distance(t *testing.T) {
	l := newLab(t)
	l.shape(false, "50ms", "200mbit", "50ms", true)
	l.shape(true, "50ms", "200mbit", "50ms", true)
	run, _ := l.run([]string{"-duration", "20s"})
	expectUses(t, run, verdict.Idle, result.Warn, verdict.VideoCall, verdict.Gaming)
	for _, u := range []string{verdict.VideoCall, verdict.Gaming} {
		for _, x := range condition(t, run, u, verdict.Idle).Components {
			if x.ID != verdict.RoundTrip && x.Status != result.Pass {
				t.Errorf("%s: %s is %s on a path that is only far", u, x.ID, x.Status)
			}
		}
	}

	l.shape(false, "125ms", "200mbit", "50ms", true)
	l.shape(true, "125ms", "200mbit", "50ms", true)
	run, _ = l.run(append([]string{"-duration", "20s"}, baselineOnly...))
	expectUses(t, run, verdict.Idle, result.Fail, verdict.VideoCall, verdict.Gaming)
}
