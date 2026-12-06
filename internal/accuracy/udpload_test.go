//go:build accuracy && linux

package accuracy

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/baseline"
	"github.com/Lynthar/ConnVerifier/internal/probe/udpload"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// udpst is the reference implementation of the UDP Speed Test Protocol, OB-UDPST,
// built on this host; the comparisons are skipped without it.
var udpst = func() string {
	if p := os.Getenv("UDPST"); p != "" {
		return p
	}
	return "/tmp/udpcap/obudpst-9.1.1/udpst"
}()

// ipShare is how much of a token bucket's rate is IP packets when they are full
// 1250-byte ones: the bucket meters the 14-byte Ethernet header too.
const ipShare = 1250.0 / 1264.0

// udpLoad runs check with udp-load and the checks in also, and returns the
// udp-load result.
func (l *lab) udpLoad(also ...string) (c result.Check, run result.Run) {
	l.t.Helper()
	return l.udpLoadAs(nil, also...)
}

// udpLoadAs is udpLoad with the command wrapped in prefix.
func (l *lab) udpLoadAs(prefix []string, also ...string) (c result.Check, run result.Run) {
	l.t.Helper()
	keep := nodeChecks
	nodeChecks = append([]string{udpload.ID}, also...)
	defer func() { nodeChecks = keep }()
	run, _ = l.run(nil, prefix...)
	for _, c := range run.Checks {
		if c.ID == udpload.ID {
			return c, run
		}
	}
	l.t.Fatalf("no udp-load result\n%s", l.stderr)
	return c, run
}

func logUDP(t *testing.T, c result.Check) {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "%s", c.Status)
	for _, dir := range []string{"download", "upload"} {
		v, m := value(c, dir+".capacity")
		held, _ := value(c, dir+".capacity.held")
		at, _ := value(c, dir+".congested.at")
		loss, _ := value(c, dir+".capacity.loss")
		bound := ""
		if m.AtLeast {
			bound = "≥ "
		}
		fmt.Fprintf(&b, " | %s %s%.2f held %.2f congested@%.0f ms loss %.2f%%", dir, bound, v, held, at, loss)
	}
	fmt.Fprintf(&b, " | %v %s", inferred(c), warnings(c))
	t.Log(b.String())
}

// within fails unless the direction's capacity is exact and within tol of want.
func within(t *testing.T, c result.Check, dir string, want, tol float64) {
	t.Helper()
	v, m := value(c, dir+".capacity")
	if m.AtLeast || v < want*(1-tol) || v > want*(1+tol) {
		t.Errorf("%s capacity %.2f Mbit/s (lower bound: %v), want %.2f ± %.0f%%", dir, v, m.AtLeast, want, tol*100)
	}
}

// referenceMax runs the reference implementation over the lab's path in one
// direction and returns the maximum IP-layer capacity it reports, in Mbit/s; ok is
// false when a step of the wall clock spoiled the run.
func (l *lab) referenceMax(downstream bool) (v float64, ok bool) {
	l.t.Helper()
	if _, err := os.Stat(udpst); err != nil {
		l.t.Skipf("no reference implementation at %s", udpst)
	}
	server := exec.Command("ip", "netns", "exec", nodeNS, udpst, "-j", "-a", "accuracy", nodeIP)
	if err := server.Start(); err != nil {
		l.t.Fatal(err)
	}
	defer func() { server.Process.Kill(); server.Wait() }()
	time.Sleep(300 * time.Millisecond)
	dir := "-u"
	if downstream {
		dir = "-d"
	}
	out, err := exec.Command("ip", "netns", "exec", clientNS, udpst, dir, "-j", "-o", "-a", "accuracy", "-s", nodeIP).CombinedOutput()
	m := regexp.MustCompile(`Maximum Mbps\(L3/IP\): ([0-9.]+)`).FindSubmatch(out)
	if err != nil || m == nil {
		l.t.Fatalf("udpst: %v\n%s", err, out)
	}
	v, _ = strconv.ParseFloat(string(m[1]), 64)
	if stepped.Match(out) {
		l.t.Logf("a reference run with a clock step, left out:\n%s", out)
		return v, false
	}
	return v, true
}

// stepped matches what the wall clock stepping back during a reference run leaves
// in its output, which also times sub-intervals by that clock: a negative least
// one-way delay, or a round-trip variation wrapped below zero.
var stepped = regexp.MustCompile(`One-Way Delay\(ms\): -|4294[0-9]{6}`)

// symmetric shapes both directions to rate Mbit/s with 10 ms of delay each way
// and a queue of queue.
func (l *lab) symmetric(rate int, queue string) {
	l.shape(true, "10ms", fmt.Sprintf("%dmbit", rate), queue, false)
	l.shape(false, "10ms", fmt.Sprintf("%dmbit", rate), queue, false)
}

// C1: 100 Mbit/s each way. Both capacities within 5% of the IP share of the rate,
// found and held; and within 5% of what the reference implementation reports.
func TestC1Capacity100(t *testing.T) {
	l := newLab(t)
	l.symmetric(100, "50ms")
	var cs []result.Check
	for run := range 3 {
		c, _ := l.udpLoad()
		logUDP(t, c)
		if c.Status != result.Pass {
			t.Errorf("run %d: status %s", run, c.Status)
		}
		within(t, c, "download", 100*ipShare, 0.05)
		within(t, c, "upload", 100*ipShare, 0.05)
		cs = append(cs, c)
	}
	l.matchesReference(cs, 0)
}

// matchesReference fails unless the median capacity of cs each way is within 5%
// of the median of three runs of the reference implementation over the same path,
// each after the path rested idle (a token bucket refilling). A reference run a
// clock step spoiled is run again, six runs at most.
func (l *lab) matchesReference(cs []result.Check, rest time.Duration) {
	l.t.Helper()
	median := func(v []float64) float64 { return slices.Sorted(slices.Values(v))[len(v)/2] }
	for _, dir := range []string{"download", "upload"} {
		var ours, refs []float64
		for _, c := range cs {
			v, _ := value(c, dir+".capacity")
			ours = append(ours, v)
		}
		for try := 0; len(refs) < 3 && try < 6; try++ {
			time.Sleep(rest)
			if v, ok := l.referenceMax(dir == "download"); ok {
				refs = append(refs, v)
			}
		}
		l.t.Logf("%s: %v Mbit/s, the reference implementation %v", dir, ours, refs)
		if len(refs) < 3 {
			l.t.Errorf("%s: only %d of 6 reference runs without a clock step: stop the guest's time sync", dir, len(refs))
			continue
		}
		if v, ref := median(ours), median(refs); v < ref*0.95 || v > ref*1.05 {
			l.t.Errorf("%s capacity %.2f Mbit/s, the reference implementation's %.2f", dir, v, ref)
		}
	}
}

// C3: 1 Gbit/s each way, a hundred thousand packets a second. Either both ends
// keep up and the capacity is within 5%, or it is a lower bound that says why.
func TestC3Gigabit(t *testing.T) {
	l := newLab(t)
	l.symmetric(1000, "50ms")
	for range 3 {
		c, _ := l.udpLoad()
		logUDP(t, c)
		for _, dir := range []string{"download", "upload"} {
			v, m := value(c, dir+".capacity")
			switch {
			case m.AtLeast && len(inferred(c)) > 0 && v <= 1000*ipShare*1.05:
			case !m.AtLeast && v >= 1000*ipShare*0.95 && v <= 1000*ipShare*1.05:
			default:
				t.Errorf("%s capacity %.1f Mbit/s (lower bound: %v, inferences %v)", dir, v, m.AtLeast, inferred(c))
			}
		}
	}
}

// C2: 20 Mbit/s down and 5 up. At these rates a millisecond holds few packets, and
// more of the bucket goes to Ethernet headers of short ones: 6%.
func TestC2Asymmetric(t *testing.T) {
	l := newLab(t)
	l.shape(true, "10ms", "5mbit", "50ms", false)
	l.shape(false, "10ms", "20mbit", "50ms", false)
	var cs []result.Check
	for range 3 {
		c, _ := l.udpLoad()
		logUDP(t, c)
		within(t, c, "download", 20*ipShare, 0.06)
		within(t, c, "upload", 5*ipShare, 0.06)
		cs = append(cs, c)
	}
	l.matchesReference(cs, 0)
}

// C4: nothing limits the path but the two hosts. The capacities are lower bounds.
func TestC4Unlimited(t *testing.T) {
	l := newLab(t)
	l.netem(true, "delay 10ms limit 100000")
	l.netem(false, "delay 10ms limit 100000")
	c, _ := l.udpLoad()
	logUDP(t, c)
	for _, dir := range []string{"download", "upload"} {
		if v, m := value(c, dir+".capacity"); !m.AtLeast || v < 500 {
			t.Errorf("%s capacity %.0f Mbit/s, lower bound %v; want a lower bound", dir, v, m.AtLeast)
		}
	}
	if c.Status != result.Warn {
		t.Errorf("status %s, want WARN", c.Status)
	}
}

// C9: the client is held to a tenth of a processor on a 1 Gbit/s path. It can
// neither send nor take in that much: both capacities are lower bounds, each with
// an inference that names this host.
func TestC9ThrottledClient(t *testing.T) {
	l := newLab(t)
	l.symmetric(1000, "50ms")
	c, _ := l.udpLoadAs([]string{"systemd-run", "--quiet", "--scope", "-p", "CPUQuota=10%"})
	logUDP(t, c)
	host := 0
	for _, k := range inferred(c) {
		if strings.HasSuffix(k, ".host") || strings.HasSuffix(k, "host_limited") {
			host++
		}
	}
	for _, dir := range []string{"download", "upload"} {
		if v, m := value(c, dir+".capacity"); v > 0 && !m.AtLeast {
			t.Errorf("%s capacity %.1f Mbit/s is not a lower bound", dir, v)
		}
	}
	if c.Status == result.Pass || host == 0 {
		t.Errorf("status %s, inferences %v; want this host named", c.Status, inferred(c))
	}
}

// C11: the path dies six seconds into the downstream test. That test ends as cut
// short with what it had, the upstream one gets no answer, and the node sends
// nothing more.
func TestC11PathFails(t *testing.T) {
	l := newLab(t)
	l.symmetric(100, "50ms")
	go func() {
		time.Sleep(6 * time.Second)
		for _, x := range []struct{ ns, ifc string }{{clientNS, clientIf}, {nodeNS, nodeIf}} {
			exec.Command("tc", "-n", x.ns, "qdisc", "replace", "dev", x.ifc, "root", "netem", "loss", "100%").Run()
		}
	}()
	c, _ := l.udpLoad()
	logUDP(t, c)
	if v, m := value(c, "download.capacity"); !m.AtLeast || v < 90 {
		t.Errorf("download capacity %.1f Mbit/s, lower bound %v", v, m.AtLeast)
	}
	if !strings.Contains(strings.Join(inferred(c), " "), "cut_short.quiet") || !strings.Contains(warnings(c), "no_answer") {
		t.Errorf("inferences %v, warnings %s", inferred(c), warnings(c))
	}
	sent := func() string {
		out, _ := exec.Command("tc", "-n", nodeNS, "-s", "qdisc", "show", "dev", nodeIf).Output()
		return regexp.MustCompile(`Sent \d+ bytes`).FindString(string(out))
	}
	before := sent()
	time.Sleep(2 * time.Second)
	if after := sent(); before == "" || before != after {
		t.Errorf("the node still sends after the test: %q then %q", before, after)
	}
}

// C5: 100 Mbit/s with 1% of packets lost at random. Recorded: loss that does not
// come from the rate holds the search under the capacity.
func TestC5RandomLoss(t *testing.T) {
	l := newLab(t)
	l.shape(true, "10ms loss 1%", "100mbit", "50ms", false)
	l.shape(false, "10ms loss 1%", "100mbit", "50ms", false)
	for range 3 {
		c, _ := l.udpLoad()
		logUDP(t, c)
		for _, dir := range []string{"download", "upload"} {
			if v, _ := value(c, dir+".capacity"); v > 100*ipShare*1.05 {
				t.Errorf("%s capacity %.2f Mbit/s over a 100 Mbit/s path", dir, v)
			}
		}
	}
}

// C6: a burst allowance. The path passes 300 Mbit/s until 75 MB have gone, then
// 100: the best second is the first, what held the second, and the check says so.
// The peak bucket holds 16 packets: with one packet's worth the qdisc's timer, not
// the path, sets the peak, and it differs by how a sender spaces its packets.
func TestC6BurstAllowance(t *testing.T) {
	l := newLab(t)
	for _, x := range []struct{ ns, ifc string }{{clientNS, clientIf}, {nodeNS, nodeIf}} {
		exec.Command("tc", "-n", x.ns, "qdisc", "del", "dev", x.ifc, "root").Run()
		sh(t, "tc", "-n", x.ns, "qdisc", "add", "dev", x.ifc, "root", "handle", "1:", "netem", "limit", "100000", "delay", "10ms")
		sh(t, "tc", "-n", x.ns, "qdisc", "add", "dev", x.ifc, "parent", "1:1", "handle", "10:", "tbf",
			"rate", "100mbit", "burst", "75mb", "peakrate", "300mbit", "mtu", "20000", "latency", "50ms")
	}
	const refill = 8 * time.Second // 75 MB at 100 Mbit/s refills in 6 s
	var cs []result.Check
	for run := range 3 {
		if run > 0 {
			time.Sleep(refill)
		}
		c, _ := l.udpLoad()
		logUDP(t, c)
		for _, dir := range []string{"download", "upload"} {
			within(t, c, dir, 300*ipShare, 0.05)
			if held, _ := value(c, dir+".capacity.held"); held < 100*ipShare*0.95 || held > 100*ipShare*1.05 {
				t.Errorf("%s: held %.1f Mbit/s, want %.1f", dir, held, 100*ipShare)
			}
		}
		if !noted(c, "udp_load.inference.not_held") && !strings.Contains(strings.Join(inferred(c), " "), "not_held") {
			t.Errorf("no inference that the best second did not hold: %v", inferred(c))
		}
		cs = append(cs, c)
	}
	l.matchesReference(cs, refill)
}

// C7: 100 Mbit/s with 300 ms of round trip. Feedback is six intervals old when it
// arrives: 10%.
func TestC7LongPath(t *testing.T) {
	l := newLab(t)
	l.shape(true, "150ms", "100mbit", "50ms", false)
	l.shape(false, "150ms", "100mbit", "50ms", false)
	for range 3 {
		c, _ := l.udpLoad()
		logUDP(t, c)
		within(t, c, "download", 100*ipShare, 0.10)
		within(t, c, "upload", 100*ipShare, 0.10)
	}
}

// C8: the same rate behind a queue of two seconds and behind one of two
// milliseconds. The capacity is the path's either way.
func TestC8QueueDepth(t *testing.T) {
	for name, set := range map[string]func(l *lab){
		"deep":    func(l *lab) { l.symmetric(100, "2000ms") },
		"shallow": func(l *lab) { l.shallow(100) },
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t)
			set(l)
			c, _ := l.udpLoad()
			logUDP(t, c)
			within(t, c, "download", 100*ipShare, 0.05)
			within(t, c, "upload", 100*ipShare, 0.05)
		})
	}
}

// C10: the speed test port is dropped on the way while STAMP passes. Neither
// direction starts, and the result names the port.
func TestC10PortBlocked(t *testing.T) {
	l := newLab(t)
	sh(t, "ip", "netns", "exec", nodeNS, "nft", "add table inet cvacc; add chain inet cvacc in { type filter hook input priority 0; }; add rule inet cvacc in udp dport 7445 drop")
	c, run := l.udpLoad(baseline.UDPID)
	logUDP(t, c)
	if c.Status != result.Error || !strings.Contains(strings.Join(inferred(c), " "), "port_blocked") {
		var b bytes.Buffer
		for _, x := range run.Checks {
			fmt.Fprintf(&b, "%s:%s ", x.ID, x.Status)
		}
		t.Errorf("status %s, inferences %v (%s)", c.Status, inferred(c), b.String())
	}
}

// C14: the invite's load traffic covers about half of each test at 100 Mbit/s. The
// node stops them, and the capacities are lower bounds.
func TestC14NodeBudget(t *testing.T) {
	l := newLab(t, "-max-load-mb", "120")
	l.symmetric(100, "50ms")
	c, _ := l.udpLoad()
	logUDP(t, c)
	if c.Status != result.Warn || !strings.Contains(strings.Join(inferred(c), " "), "budget") || !strings.Contains(warnings(c), "udp_load.warning.budget") {
		t.Errorf("status %s, inferences %v, warnings %s; want the download cut by the budget and the upload starved of it", c.Status, inferred(c), warnings(c))
	}
	for _, dir := range []string{"download", "upload"} {
		if v, m := value(c, dir+".capacity"); v > 0 && !m.AtLeast {
			t.Errorf("%s capacity %.1f Mbit/s is not a lower bound", dir, v)
		}
	}
}
