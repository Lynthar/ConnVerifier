package udpload

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/memnet"
	"github.com/Lynthar/ConnVerifier/internal/node"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/udpstp"
)

// memNode is a real node in memory: TLS, HTTP/2 and the UDP speed test port, with
// no sockets.
type memNode struct {
	inv   protocol.Invite
	ln    *memnet.Listener
	speed *memnet.PacketConn // nil: the node takes no UDP speed tests
}

func startNode(t *testing.T, speed bool, loadMB int64) memNode {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "node")
	lim := node.DefaultInviteLimits
	if loadMB > 0 {
		lim.MaxLoadBytes = loadMB * 1e6
	}
	inv, err := node.CreateInvite(dir, "mem", []string{"192.0.2.10:7443"}, 0, lim)
	if err != nil {
		t.Fatal(err)
	}
	var cfg node.Config
	fs := flag.NewFlagSet("node", flag.ContinueOnError)
	cfg.RegisterFlags(fs)
	fs.Parse([]string{"-state-dir", dir})
	n := memNode{inv: inv, ln: memnet.NewListener()}
	sk := node.Sockets{TCP: n.ln}
	if speed {
		n.speed = memnet.NewPacketConn("192.0.2.10:7445")
		sk.Speed = n.speed
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { node.ServeOn(ctx, sk, cfg, "vtest"); close(stopped) }()
	t.Cleanup(func() { cancel(); <-stopped })
	return n
}

// policer passes datagrams up to mbps of IP packets and drops the rest, as a rate
// limit without a queue does.
func policer(mbps float64) memnet.Filter {
	var mu sync.Mutex
	const burst = 20_000.0 // bytes
	tokens, last := burst, time.Now()
	return func(b []byte) [][]byte {
		mu.Lock()
		defer mu.Unlock()
		now := time.Now()
		tokens, last = min(burst, tokens+now.Sub(last).Seconds()*mbps*1e6/8), now
		if n := float64(len(b) + 28); tokens >= n {
			tokens -= n
			return [][]byte{b}
		}
		return nil
	}
}

// memRun is a short run against n: tests of 2 s in sub-intervals of 250 ms, with
// up filtering what this host sends.
func memRun(n memNode, up memnet.Filter) Config {
	p := udpstp.Defaults
	p.Duration, p.SubInt, p.TrialInt = 2*time.Second, 250*time.Millisecond, 25*time.Millisecond
	return Config{
		p: p, pause: 50 * time.Millisecond, dialTimeout: time.Second, slipLimit: time.Second, cpuMax: 2,
		setupWait: 500 * time.Millisecond, retryWait: 100 * time.Millisecond, quiet: time.Second,
		dial:     n.ln.Dial,
		drops:    func() (uint64, bool) { return 0, true },
		sendErrs: func() (uint64, bool) { return 0, true },
		dialUDP: func(context.Context, netip.AddrPort, string) (net.Conn, error) {
			c := n.speed.Dial()
			c.Out = up
			return c, nil
		},
	}
}

func check(t *testing.T, n memNode, cfg Config, earlier ...result.Check) result.Check {
	t.Helper()
	c, err := Run(context.Background(), cfg, n.inv, "vtest", earlier)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return c
}

func metric(t *testing.T, c result.Check, id string) result.Metric {
	t.Helper()
	for _, m := range c.Metrics {
		if m.ID == id {
			if m.Value == nil {
				t.Fatalf("metric %s has no value", id)
			}
			return m
		}
	}
	t.Fatalf("no metric %s in %+v (status %s, error %+v, warnings %+v)", id, c.Metrics, c.Status, c.Error, c.Warnings)
	return result.Metric{}
}

func keys(ms []result.Message) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Key)
	}
	return out
}

func has(ms []result.Message, key string) bool {
	for _, m := range ms {
		if m.Key == key {
			return true
		}
	}
	return false
}

// sentShort reports whether dir's sender fell short of what the test had it send, which
// makes any capacity a lower bound: this host had too little CPU, as shared CI machines can.
func sentShort(t *testing.T, c result.Check, dir string) bool {
	t.Helper()
	return *metric(t, c, dir+".load.sent").Value < sentShare**metric(t, c, dir+".load.offered").Value
}

// A path that passes 30 Mbit/s each way and drops the rest: both directions find
// it, with congestion confirmed and the later sub-intervals holding the value.
func TestRunFindsThePolicedRate(t *testing.T) {
	before := runtime.NumGoroutine()
	t.Cleanup(func() {
		deadline := time.Now().Add(5 * time.Second)
		for runtime.NumGoroutine() > before {
			if time.Now().After(deadline) {
				t.Fatalf("%d goroutines after the node stopped, %d before", runtime.NumGoroutine(), before)
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	n := startNode(t, true, 0)
	n.speed.Out = policer(30)
	var events []progress.Event
	ctx := progress.With(t.Context(), func(e progress.Event) { events = append(events, e) })
	c, err := Run(ctx, memRun(n, policer(30)), n.inv, "vtest", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Status != result.Pass && c.Status != result.Warn {
		t.Fatalf("status %s, error %+v, warnings %v, inferences %v", c.Status, c.Error, keys(c.Warnings), keys(c.Inferences))
	}
	peaks := make(map[string]float64)
	counts := make(map[string]int)
	for _, e := range events {
		if e.Kind != progress.Rate || e.Check != c.ID || e.Family != c.Path.Family || (e.Direction != "download" && e.Direction != "upload") {
			t.Fatalf("rate event %+v", e)
		}
		peaks[e.Direction] = max(peaks[e.Direction], e.BitsPerSecond)
		counts[e.Direction]++
	}
	filled := true
	for _, dir := range []string{"download", "upload"} {
		capacity := metric(t, c, dir+".capacity")
		n := int(*metric(t, c, dir+".subintervals").Value)
		// The downstream receiver may close its last sub-interval while making
		// the final Status, which carries the previously completed one.
		missing := n - counts[dir]
		if n < 7 || n > 9 || (missing != 0 && !(dir == "download" && missing == 1)) {
			t.Errorf("%s: %d complete sub-intervals of a 2 s test in 250 ms ones, %d rate events", dir, n, counts[dir])
		}
		peak := result.Mbps("", peaks[dir])
		if *peak.Value <= 0 || *peak.Value > *capacity.Value || (missing == 0 && *peak.Value != *capacity.Value) {
			t.Errorf("%s peak rate %v Mbit/s, capacity %v", dir, *peak.Value, *capacity.Value)
		}
		if sent, offered := *metric(t, c, dir+".load.sent").Value, *metric(t, c, dir+".load.offered").Value; sent > offered || sent < offered/2 {
			t.Errorf("%s: sent %v of %v bytes offered", dir, sent, offered)
		}
		if sentShort(t, c, dir) {
			filled = false
			if *capacity.Value > 33 || !capacity.AtLeast {
				t.Errorf("%s capacity %.1f Mbit/s (at least: %v) from a sender short of what it had to send", dir, *capacity.Value, capacity.AtLeast)
			}
			continue
		}
		if *capacity.Value < 25 || *capacity.Value > 33 || capacity.AtLeast {
			t.Errorf("%s capacity %.1f Mbit/s (at least: %v), want about 30", dir, *capacity.Value, capacity.AtLeast)
		}
		if held := metric(t, c, dir+".capacity.held"); *held.Value < 24 || *held.Value > 33 {
			t.Errorf("%s held %.1f Mbit/s", dir, *held.Value)
		}
		if at := *metric(t, c, dir+".congested.at").Value; at <= 0 || at > 1500 {
			t.Errorf("%s: congestion confirmed at %v ms", dir, at)
		}
	}
	if filled && (has(c.Inferences, "udp_load.inference.no_congestion") || has(c.Inferences, "udp_load.inference.not_held")) {
		t.Errorf("inferences %v", keys(c.Inferences))
	}
	if tr := c.Node.Traffic; tr == nil || tr.SentBytes == 0 || tr.ReceivedBytes == 0 {
		t.Errorf("node traffic %+v", tr)
	}
}

// Replay the same signed feedback, including repeated and out-of-order reports.
func TestReportedSubIntervalsLeaveResultUnchanged(t *testing.T) {
	keys := protocol.DeriveUDPSTPKeys([]byte("test"), 1)
	intervals := subs(10, 20, 30)
	var events []progress.Event
	with := progress.With(t.Context(), func(e progress.Event) { events = append(events, e) })
	var without []byte
	for i, ctx := range []context.Context{t.Context(), with} {
		client, peer := net.Pipe()
		go func() {
			defer peer.Close()
			for _, seq := range []int{1, 2, 1, 2, 3} {
				st := protocol.UDPSTPStatus{SubIntSeq: uint32(seq), SubInt: intervals[seq-1], Auth: protocol.UDPSTPAuth{Mode: protocol.UDPSTPAuthStatus}}
				if seq == 3 {
					st.Rate.Interval1 = 1 // ends the test without a paced sender
				}
				b := st.Marshal(keys.Server)
				if _, err := peer.Write(b[:]); err != nil {
					return
				}
			}
		}()
		r := run{ipv6: true, rate: progress.Rates(ctx, ID, "ipv6"), cfg: Config{quiet: time.Second}}
		s := side{upstream: true, p: udpstp.Defaults}
		r.up(ctx, client, keys, protocol.UDPSTPRate{}, &s)
		client.Close()
		c := judged("ipv6", true, s)
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			without = b
		} else if !bytes.Equal(b, without) {
			t.Fatalf("without progress: %s\nwith progress: %s", without, b)
		}
	}
	if len(events) != len(intervals) {
		t.Fatalf("got %d events for %d sub-intervals", len(events), len(intervals))
	}
	for i, e := range events {
		sub := intervals[i]
		want := float64(sub.Bytes+48*uint64(sub.Datagrams)) * 8
		if e.Kind != progress.Rate || e.Check != ID || e.Family != "ipv6" || e.Direction != "upload" || e.BitsPerSecond != want {
			t.Errorf("sub-interval %d: %+v, want %v bit/s", i+1, e, want)
		}
	}
}

func TestRunNodeWithoutSpeedTests(t *testing.T) {
	n := startNode(t, false, 0)
	cfg := memRun(n, nil)
	cfg.dialUDP = func(context.Context, netip.AddrPort, string) (net.Conn, error) { t.Fatal("dialed"); return nil, nil }
	c := check(t, n, cfg)
	if c.Status != result.Unsupported || !has(c.Warnings, "udp_load.unsupported.node_without_udp") {
		t.Fatalf("status %s, warnings %v", c.Status, keys(c.Warnings))
	}
}

// Nothing this host sends to the speed test port arrives: neither direction
// starts. With the idle UDP check answered on the same family, the port is named.
func TestRunPortBlocked(t *testing.T) {
	n := startNode(t, true, 0)
	drop := func([]byte) [][]byte { return nil }
	cfg := memRun(n, drop)
	c := check(t, n, cfg)
	if c.Status != result.Error || c.Error == nil || c.Error.Key != "udp_load.error.no_answer.setup" || len(c.Inferences) != 0 {
		t.Fatalf("status %s, error %+v, inferences %v", c.Status, c.Error, keys(c.Inferences))
	}
	idle := result.Check{ID: "udp-baseline", Status: result.Pass, Path: result.Path{Family: "ipv4"}}
	c = check(t, n, cfg, idle)
	if c.Status != result.Error || !has(c.Inferences, "udp_load.inference.port_blocked") {
		t.Fatalf("status %s, inferences %v", c.Status, keys(c.Inferences))
	}
}

// The node's budget runs out in the middle of each test: it stops them itself and
// says why, and the values are lower bounds.
func TestRunNodeBudget(t *testing.T) {
	n := startNode(t, true, 3) // 3 MB for both tests
	n.speed.Out = policer(30)
	c := check(t, n, memRun(n, policer(30)))
	if c.Status != result.Warn && c.Status != result.Invalid {
		t.Fatalf("status %s, warnings %v, inferences %v", c.Status, keys(c.Warnings), keys(c.Inferences))
	}
	if !has(c.Inferences, "udp_load.inference.budget") && !has(c.Warnings, "udp_load.warning.too_short") {
		t.Errorf("warnings %v, inferences %v", keys(c.Warnings), keys(c.Inferences))
	}
	for _, m := range c.Metrics {
		if (m.ID == "download.capacity" || m.ID == "upload.capacity") && !m.AtLeast {
			t.Errorf("%s is not a lower bound after the budget cut the test", m.ID)
		}
	}
}

// The path dies early in the downstream test: this end gives up once the node has
// been silent long enough, with too little to judge, and the upstream test that
// follows gets no answer.
func TestRunPathFails(t *testing.T) {
	n := startNode(t, true, 0)
	var mu sync.Mutex
	passed := 0
	dead := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return passed > 300
	}
	n.speed.Out = func(b []byte) [][]byte {
		mu.Lock()
		defer mu.Unlock()
		if passed++; passed > 300 { // about a tenth of a second of the test
			return nil
		}
		return [][]byte{b}
	}
	c := check(t, n, memRun(n, func(b []byte) [][]byte {
		if dead() {
			return nil
		}
		return [][]byte{b}
	}))
	if c.Status != result.Invalid {
		t.Fatalf("status %s, warnings %v", c.Status, keys(c.Warnings))
	}
	if !has(c.Warnings, "udp_load.warning.too_short") || !has(c.Warnings, "udp_load.warning.no_answer.setup") {
		t.Errorf("warnings %v", keys(c.Warnings))
	}
}

// dropFirst passes everything but the first datagram of length n.
func dropFirst(n int) memnet.Filter {
	var done atomic.Bool
	return func(b []byte) [][]byte {
		if len(b) == n && done.CompareAndSwap(false, true) {
			return nil
		}
		return [][]byte{b}
	}
}

// The first Setup Request is lost: the download asks again from a new socket and is
// measured, and the result says it was asked twice.
func TestRunRetriesALostSetup(t *testing.T) {
	n := startNode(t, true, 0)
	n.speed.Out = policer(30)
	c := check(t, n, memRun(n, dropFirst(protocol.UDPSTPSetupLen)))
	if c.Status != result.Pass && c.Status != result.Warn {
		t.Fatalf("status %s, error %+v, warnings %v", c.Status, c.Error, keys(c.Warnings))
	}
	metric(t, c, "download.capacity")
	metric(t, c, "upload.capacity")
	var notes []string
	for _, w := range c.Warnings {
		if w.Key == "udp_load.note.retried" {
			notes = append(notes, w.Params["phase"].(string))
		}
	}
	if len(notes) != 1 || notes[0] != "download" {
		t.Errorf("retried in %v, warnings %v", notes, keys(c.Warnings))
	}
}

// The node's answer to the first activation is lost: it runs a test nobody hears
// until it gives up, then the retry is measured with its own counts, not that one's.
func TestRunRetriesALostActivationAnswer(t *testing.T) {
	n := startNode(t, true, 0)
	policed := policer(30)
	lost := dropFirst(protocol.UDPSTPActivationLen)
	n.speed.Out = func(b []byte) [][]byte {
		if len(lost(b)) == 0 {
			return nil
		}
		return policed(b)
	}
	cfg := memRun(n, policer(30))
	cfg.retryWait = 3500 * time.Millisecond // the node's own wait for a silent client
	c := check(t, n, cfg)
	if c.Status != result.Pass && c.Status != result.Warn {
		t.Fatalf("status %s, error %+v, warnings %v", c.Status, c.Error, keys(c.Warnings))
	}
	if !has(c.Warnings, "udp_load.note.retried") {
		t.Errorf("warnings %v", keys(c.Warnings))
	}
	if offered := *metric(t, c, "download.load.offered").Value; offered < 2e6 {
		t.Errorf("download offered %v bytes: the counts of the test nobody heard", offered)
	}
}

// The host's UDP send errors rise during the upstream test: its system held the
// sender back, so the upload is a lower bound whatever the sender itself saw.
func TestRunCountsTheHostsSendErrors(t *testing.T) {
	n := startNode(t, true, 0)
	n.speed.Out = policer(30)
	cfg := memRun(n, policer(30))
	var errs atomic.Uint64
	cfg.sendErrs = func() (uint64, bool) { return errs.Add(2500), true }
	c := check(t, n, cfg)
	var refused any
	for _, i := range c.Inferences {
		if i.Key == "udp_load.inference.sender_limited.host" {
			refused = i.Params["refused"]
		}
	}
	if refused != uint64(2500) || !metric(t, c, "upload.capacity").AtLeast {
		t.Errorf("refused %v, inferences %v", refused, keys(c.Inferences))
	}
	if metric(t, c, "download.capacity").AtLeast && !sentShort(t, c, "download") {
		t.Errorf("download a lower bound: inferences %v", keys(c.Inferences))
	}
}
