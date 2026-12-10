//go:build accuracy && linux

package accuracy

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

// timelineRun is a stability -only stability run from the client namespace on
// IPv4, started in the background so a test can change the path while it runs.
type timelineRun struct {
	t       *testing.T
	cmd     *exec.Cmd
	stdout  bytes.Buffer
	stderr  bytes.Buffer
	started time.Time
	home    string // where it keeps its results
}

func (l *portsLab) startTimeline(duration string, save bool) *timelineRun {
	l.t.Helper()
	r := &timelineRun{t: l.t, home: l.t.TempDir()}
	args := []string{"netns", "exec", pClientNS, bin, "stability", "-format", "json", "-family", "4",
		"-node", l.invite, "-only", "stability", "-duration", duration}
	if !save {
		args = append(args, "-no-save")
	}
	r.cmd = exec.Command("ip", args...)
	r.cmd.Env = append(os.Environ(), "XDG_STATE_HOME="+r.home, "XDG_CONFIG_HOME="+r.home, "HOME="+r.home)
	r.cmd.Stdout, r.cmd.Stderr = &r.stdout, &r.stderr
	r.started = time.Now()
	startProcess(l.t, r.cmd)
	return r
}

// at sleeps until d after the run started.
func (r *timelineRun) at(d time.Duration) time.Time {
	time.Sleep(time.Until(r.started.Add(d)))
	return time.Now()
}

func (r *timelineRun) result() result.Check {
	r.t.Helper()
	err := r.cmd.Wait()
	var run result.Run
	if parseErr := json.Unmarshal(r.stdout.Bytes(), &run); parseErr != nil {
		r.t.Fatalf("stability: %v; reading result: %v\n%s", err, parseErr, r.stderr.String())
	}
	for _, c := range run.Checks {
		if c.ID == "stability" && c.Path.Family == "ipv4" {
			for _, e := range c.Events {
				// absolute: the VM's wall clock is stepped back every 10 s, so it drifts
				// several seconds from r.started's monotonic reading over a run
				r.t.Logf("event %s at %s for %d ms, open %v, %v", e.Kind, e.At.Format(time.RFC3339), e.DurationMs, e.Open, e.Params)
			}
			return c
		}
	}
	r.t.Fatalf("no stability check\n%s", r.stdout.String())
	return result.Check{}
}

// router runs a command in the router namespace.
func (l *portsLab) router(args ...string) {
	l.t.Helper()
	sh(l.t, append([]string{"ip", "netns", "exec", pRouterNS}, args...)...)
}

// eventsOf returns the events of kind in c.
func eventsOf(c result.Check, kind string) []result.Event {
	var es []result.Event
	for _, e := range c.Events {
		if e.Kind == kind {
			es = append(es, e)
		}
	}
	return es
}

// eventWithin fails unless the one event of kind in c starts within a window (10 s)
// of from and, for an interval, ends within a window of to.
func eventWithin(t *testing.T, c result.Check, kind string, from, to time.Time) {
	t.Helper()
	es := eventsOf(c, kind)
	if len(es) != 1 {
		t.Fatalf("%d %s events, want 1", len(es), kind)
	}
	e := es[0]
	if d := e.At.Sub(from).Abs(); d > 10*time.Second {
		t.Errorf("%s starts %s from the injection, want within 10 s", kind, d)
	}
	if !to.IsZero() {
		end := e.At.Add(time.Duration(e.DurationMs) * time.Millisecond)
		if d := end.Sub(to).Abs(); d > 10*time.Second || e.Open {
			t.Errorf("%s ends %s from the recovery (open %v), want within 10 s", kind, d, e.Open)
		}
	}
}

// T1: a clean path for 20 minutes: no event, PASS.
func TestT1QuietPath(t *testing.T) {
	l := natLab(t, time.Hour, 0, false)
	c := l.startTimeline("20m", false).result()
	if c.Status != result.Pass || len(c.Events) != 0 {
		t.Errorf("status %s with %d events, want PASS and none", c.Status, len(c.Events))
	}
}

// T2: the path cut for 40 s from minute 5: one unreachable interval, start and
// end within a window; the long connections whose heartbeat fell in it drop.
func TestT2Outage(t *testing.T) {
	l := natLab(t, time.Hour, 0, false)
	r := l.startTimeline("8m", false)
	from := r.at(5 * time.Minute)
	l.nft(pRouterNS, "add table inet cut\nadd chain inet cut f { type filter hook forward priority -10; }\nadd rule inet cut f drop")
	to := r.at(5*time.Minute + 40*time.Second)
	l.router("nft", "delete", "table", "inet", "cut")
	c := r.result()
	eventWithin(t, c, "unreachable", from, to)
	if len(eventsOf(c, "loss")) != 0 || c.Status != result.Warn {
		t.Errorf("status %s, loss events %d; want WARN and the outage alone, not also as loss", c.Status, len(eventsOf(c, "loss")))
	}
	if len(eventsOf(c, "drop")) == 0 {
		t.Error("no drop: heartbeats due in a 40 s outage time out")
	}
}

// T3: 10% loss each way for 2 minutes from minute 5: one loss interval.
func TestT3Loss(t *testing.T) {
	l := natLab(t, time.Hour, 0, false)
	r := l.startTimeline("10m", false)
	from := r.at(5 * time.Minute)
	for _, dev := range []string{"cvp-rc", "cvp-rn"} {
		l.router("tc", "qdisc", "add", "dev", dev, "root", "netem", "loss", "10%")
	}
	to := r.at(7 * time.Minute)
	for _, dev := range []string{"cvp-rc", "cvp-rn"} {
		l.router("tc", "qdisc", "del", "dev", dev, "root")
	}
	c := r.result()
	eventWithin(t, c, "loss", from, to)
	if len(eventsOf(c, "unreachable")) != 0 {
		t.Errorf("unreachable events %d, want none", len(eventsOf(c, "unreachable")))
	}
}

// T4: 100 ms more delay for 2 minutes from minute 5: one latency interval.
func TestT4Latency(t *testing.T) {
	l := natLab(t, time.Hour, 0, false)
	r := l.startTimeline("10m", false)
	from := r.at(5 * time.Minute)
	l.router("tc", "qdisc", "add", "dev", "cvp-rn", "root", "netem", "delay", "100ms")
	to := r.at(7 * time.Minute)
	l.router("tc", "qdisc", "del", "dev", "cvp-rn", "root")
	c := r.result()
	eventWithin(t, c, "latency", from, to)
	if len(eventsOf(c, "loss")) != 0 || len(eventsOf(c, "unreachable")) != 0 {
		t.Errorf("loss %d, unreachable %d; want the latency alone", len(eventsOf(c, "loss")), len(eventsOf(c, "unreachable")))
	}
}

// T5: the router's public address changes at minute 5: one address event within
// the minute the node is asked, and the run still PASS.
func TestT5AddressChange(t *testing.T) {
	l := natLab(t, time.Hour, 0, false)
	r := l.startTimeline("8m", false)
	from := r.at(5 * time.Minute)
	l.router("nft", "flush", "chain", "ip", "nat", "post")
	l.router("nft", "add", "rule", "ip", "nat", "post", "oifname", "cvp-rn", "snat", "to", pOther4)
	c := r.result()
	es := eventsOf(c, "address")
	if len(es) != 1 || es[0].At.Sub(from) < 0 || es[0].At.Sub(from) > 70*time.Second {
		t.Fatalf("address events %v, want one within 70 s of the change", es)
	}
	if c.Status != result.Pass {
		t.Errorf("status %s, want PASS: a new address is not a fault", c.Status)
	}
}

// T6: the client killed at minute 12 of 15, after its first 10-minute segment
// closed: that segment and every event stay on disk, and report -list names the
// run as interrupted.
func TestT6KilledMidRun(t *testing.T) {
	l := natLab(t, time.Hour, 0, false)
	r := l.startTimeline("15m", true)
	r.at(2 * time.Minute)
	l.nft(pRouterNS, "add table inet cut\nadd chain inet cut f { type filter hook forward priority -10; }\nadd rule inet cut f drop")
	r.at(2*time.Minute + 30*time.Second)
	l.router("nft", "delete", "table", "inet", "cut")
	r.at(12 * time.Minute)
	r.cmd.Process.Kill() // ip netns exec runs the client in its own process
	r.cmd.Wait()
	dirs, _ := filepath.Glob(filepath.Join(r.home, "connverifier", "results", "*.d"))
	if len(dirs) != 1 {
		t.Fatalf("result directories %v, want one", dirs)
	}
	events, err := os.ReadFile(filepath.Join(dirs[0], "events.jsonl"))
	if err != nil || !strings.Contains(string(events), `"unreachable"`) {
		t.Errorf("events on disk %q (%v), want the outage", events, err)
	}
	if segs, _ := filepath.Glob(filepath.Join(dirs[0], "windows-*.jsonl")); len(segs) == 0 {
		t.Error("no finished window segment")
	}
	list := exec.Command("ip", "netns", "exec", pClientNS, bin, "report", "-list", "-lang", "en")
	list.Env = r.cmd.Env
	out, _ := list.CombinedOutput()
	if !strings.Contains(strings.ToLower(string(out)), "interrupted") {
		t.Errorf("report -list:\n%s\nwant the run listed as interrupted", out)
	}
}
