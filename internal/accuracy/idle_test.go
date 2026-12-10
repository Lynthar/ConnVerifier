//go:build accuracy && linux

package accuracy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

// stability runs connverifier stability on IPv4 from the client namespace with
// args and returns its checks by ID.
func (l *portsLab) stability(args ...string) map[string]result.Check {
	l.t.Helper()
	cmd := exec.Command("ip", append([]string{"netns", "exec", pClientNS, bin, "stability", "-format", "json", "-no-save",
		"-family", "4", "-node", l.invite}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var run result.Run
	if parseErr := json.Unmarshal(stdout.Bytes(), &run); parseErr != nil {
		l.t.Fatalf("stability: %v; reading result: %v\n%s\n%s", err, parseErr, stdout.String(), stderr.String())
	}
	checks := map[string]result.Check{}
	for _, c := range run.Checks {
		if c.Path.Family == "ipv4" {
			checks[c.ID] = c
		}
	}
	return checks
}

// bracket fails unless c is PASS with a longest survived interval below truth and
// a shortest lost one at or above it, at most width apart.
func bracket(t *testing.T, c result.Check, truth, width time.Duration) {
	t.Helper()
	survived, sm := value(c, "idle.survived")
	lost, _ := value(c, "idle.lost")
	var rungs []string
	for _, m := range c.Metrics {
		if strings.HasPrefix(m.ID, "rung.") && m.Value != nil {
			rungs = append(rungs, fmt.Sprintf("%s=%v", strings.TrimPrefix(m.ID, "rung."), *m.Value))
		}
	}
	t.Logf("%s: %s, survived %v ms, lost %v ms, rungs %v", c.ID, c.Status, survived, lost, rungs)
	ms := float64(truth.Milliseconds())
	if c.Status != result.Pass || sm.AtLeast || survived >= ms || lost < ms || lost-survived > float64(width.Milliseconds()) {
		t.Errorf("%s: %s, survived %v ms, lost %v ms; want PASS with %v in [survived, lost) at most %v wide",
			c.ID, c.Status, survived, lost, truth, width)
	}
}

// J1: a NAT forgetting TCP after 100 s and UDP after 40 s, off the ladder's rungs.
// The first round brackets each between two rungs and the second narrows it to a
// seventh: TCP within 30 s, UDP within 15 s.
func TestJ1IdleTimeouts(t *testing.T) {
	l := natLab(t, 100*time.Second, 40*time.Second, false)
	c := l.stability("-only", "tcp-idle,udp-idle", "-duration", "6m")
	bracket(t, c["tcp-idle"], 100*time.Second, 30*time.Second)
	bracket(t, c["udp-idle"], 40*time.Second, 15*time.Second)
}

// J2: 11 min for TCP and 2 min 10 s for UDP, again between rungs: the long rungs
// and their second round.
func TestJ2LongIdleTimeouts(t *testing.T) {
	l := natLab(t, 11*time.Minute, 2*time.Minute+10*time.Second, false)
	c := l.stability("-only", "tcp-idle,udp-idle", "-duration", "32m")
	bracket(t, c["tcp-idle"], 11*time.Minute, 5*time.Minute/7+time.Second)
	bracket(t, c["udp-idle"], 2*time.Minute+10*time.Second, time.Minute/7+time.Second)
}

// J3: a NAT that keeps state longer than the run: both report at least the
// longest rung the run had time for.
func TestJ3IdleBeyondTheRun(t *testing.T) {
	l := natLab(t, time.Hour, time.Hour, false)
	c := l.stability("-only", "tcp-idle,udp-idle", "-duration", "3m")
	for _, id := range []string{"tcp-idle", "udp-idle"} {
		survived, m := value(c[id], "idle.survived")
		lost, _ := value(c[id], "idle.lost")
		t.Logf("%s: %s, survived %v ms, lost %v", id, c[id].Status, survived, lost)
		if c[id].Status != result.Pass || !m.AtLeast || lost >= 0 || survived < 120000 {
			t.Errorf("%s: %s, survived %v ms (at least %v), lost %v; want PASS, at least 2 min, nothing lost",
				id, c[id].Status, survived, m.AtLeast, lost)
		}
	}
}

// J4: as J1 for TCP, the NAT answering what it no longer tracks with a reset: the
// same bracket, and the resets reported.
func TestJ4IdleTimeoutWithReset(t *testing.T) {
	l := natLab(t, 100*time.Second, 0, true)
	c := l.stability("-only", "tcp-idle", "-duration", "6m")
	bracket(t, c["tcp-idle"], 100*time.Second, 30*time.Second)
	if n, _ := value(c["tcp-idle"], "rungs.lost.reset"); n < 1 {
		t.Errorf("rungs.lost.reset %v, want the resets reported", n)
	}
}
