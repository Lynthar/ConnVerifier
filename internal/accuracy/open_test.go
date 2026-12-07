//go:build accuracy && linux

package accuracy

import (
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

const (
	downMbit, upMbit = 100, 20
	rateFloor        = 0.90
	cleanTolerance   = 0.05
	lossTolerance    = 0.10
)

func (l *lab) shapeOpen(delay string) {
	l.shape(false, delay, fmt.Sprintf("%dmbit", downMbit), "50ms", false)
	l.shape(true, delay, fmt.Sprintf("%dmbit", upMbit), "50ms", false)
}

func nsCommand(ctx context.Context, ns string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, "ip", append([]string{"netns", "exec", ns}, args...)...)
}

func startProcess(t *testing.T, cmd *exec.Cmd) *os.Process {
	t.Helper()
	if cmd.Stderr == nil {
		cmd.Stderr = t.Output()
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("%s: %v", cmd, err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	return cmd.Process
}

func startListener(t *testing.T, ns, port string, args ...string) *os.Process {
	t.Helper()
	proc := startProcess(t, nsCommand(t.Context(), ns, args...))
	waitTCP(t, ns, port, "listening", nil)
	return proc
}

// At 100 kB received the bulk upload has started. A control connection or a
// download's handshake and WebSocket pongs never carry that much to the server.
var uploadStarted = regexp.MustCompile(`\bbytes_received:[1-9][0-9]{5,}\b`)

// ss observes sockets without opening a connection to the service under test.
func waitTCP(t *testing.T, ns, port, state string, pattern *regexp.Regexp) {
	t.Helper()
	var out []byte
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); {
		var err error
		cmd := nsCommand(t.Context(), ns, "ss", "-Hnti", "state", state, "sport = :"+port)
		cmd.Stderr = t.Output()
		out, err = cmd.Output()
		if err != nil {
			t.Fatalf("ss in %s: %v\n%s", ns, err, out)
		}
		if len(out) > 0 && (pattern == nil || pattern.Match(out)) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s port %s: timed out waiting for %s socket (match %v)\n%s", ns, port, state, pattern, out)
}

func referenceOutput(t *testing.T, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := nsCommand(ctx, clientNS, args...)
	cmd.Stderr = t.Output()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v\n%s", cmd, err, out)
	}
	return out
}

func (l *lab) openCheck(id string, want result.Status, args ...string) result.Check {
	l.t.Helper()
	return l.startOpenCheck(id, want, args...)()
}

func (l *lab) startOpenCheck(id string, want result.Status, args ...string) func() result.Check {
	l.t.Helper()
	wait := l.startCheck(append([]string{"-only", id, "-family", "4"}, args...))
	return func() result.Check {
		l.t.Helper()
		run, code := wait()
		for _, c := range run.Checks {
			if c.ID != id || c.Path.Family != "ipv4" {
				continue
			}
			l.t.Logf("%s %s, inferences %v, error %v", id, c.Status, c.Inferences, c.Error)
			for _, m := range c.Metrics {
				if strings.HasSuffix(m.ID, ".goodput") && m.Value != nil {
					l.t.Logf("%s %s: %.3f Mbit/s (lower bound %t)", id, m.ID, *m.Value, m.AtLeast)
				}
			}
			wantCode := 0
			if want == result.Error {
				wantCode = 1
			}
			if c.Status != want || code != wantCode {
				l.t.Errorf("%s: %s, exit %d; want %s, exit %d\n%s", id, c.Status, code, want, wantCode, l.stderr)
			}
			return c
		}
		l.t.Fatalf("missing %s/ipv4 result\n%s", id, l.stderr)
		return result.Check{}
	}
}

func goodput(t *testing.T, c result.Check, phase string, atLeast bool) float64 {
	t.Helper()
	v, m := value(c, phase+".goodput")
	if v <= 0 || m.AtLeast != atLeast {
		t.Errorf("%s %s goodput = %v Mbit/s (lower bound %t), want a positive value with lower bound %t", c.ID, phase, v, m.AtLeast, atLeast)
	}
	return v
}

// compareGoodput logs got against ref and fails beyond tol; a tol of zero only logs.
func compareGoodput(t *testing.T, phase string, got, ref, tol float64) {
	t.Helper()
	if ref <= 0 {
		t.Fatalf("%s: missing or nonpositive reference rate %v", phase, ref)
	}
	delta := (got - ref) / ref
	t.Logf("%s: tool %.3f, reference %.3f Mbit/s, difference %+.2f%%", phase, got, ref, 100*delta)
	if tol > 0 && math.Abs(delta) > tol {
		t.Errorf("%s: %.3f Mbit/s outside %.3f ± %.0f%%", phase, got, ref, 100*tol)
	}
}

func wantError(t *testing.T, c result.Check, key string) {
	t.Helper()
	if c.Error == nil || c.Error.Key != key {
		t.Errorf("%s error = %v, want %s", c.ID, c.Error, key)
	}
}
