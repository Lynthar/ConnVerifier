package udpload

import (
	"context"
	"flag"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/memnet"
	"github.com/Lynthar/ConnVerifier/internal/node"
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
		setupWait: 500 * time.Millisecond, quiet: time.Second,
		dial:  n.ln.Dial,
		drops: func() (uint64, bool) { return 0, true },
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

// A path that passes 30 Mbit/s each way and drops the rest: both directions find
// it, with congestion confirmed and the later sub-intervals holding the value.
func TestRunFindsThePolicedRate(t *testing.T) {
	before := runtime.NumGoroutine()
	n := startNode(t, true, 0)
	n.speed.Out = policer(30)
	c := check(t, n, memRun(n, policer(30)))
	if c.Status != result.Pass && c.Status != result.Warn {
		t.Fatalf("status %s, error %+v, warnings %v, inferences %v", c.Status, c.Error, keys(c.Warnings), keys(c.Inferences))
	}
	for _, dir := range []string{"download", "upload"} {
		capacity := metric(t, c, dir+".capacity")
		if *capacity.Value < 25 || *capacity.Value > 33 || capacity.AtLeast {
			t.Errorf("%s capacity %.1f Mbit/s (at least: %v), want about 30", dir, *capacity.Value, capacity.AtLeast)
		}
		if held := metric(t, c, dir+".capacity.held"); *held.Value < 24 || *held.Value > 33 {
			t.Errorf("%s held %.1f Mbit/s", dir, *held.Value)
		}
		if n := *metric(t, c, dir+".subintervals").Value; n < 7 || n > 9 {
			t.Errorf("%s: %v complete sub-intervals of a 2 s test in 250 ms ones", dir, n)
		}
		if at := *metric(t, c, dir+".congested.at").Value; at <= 0 || at > 1500 {
			t.Errorf("%s: congestion confirmed at %v ms", dir, at)
		}
		if sent, offered := *metric(t, c, dir+".load.sent").Value, *metric(t, c, dir+".load.offered").Value; sent > offered || sent < offered/2 {
			t.Errorf("%s: sent %v of %v bytes offered", dir, sent, offered)
		}
	}
	if has(c.Inferences, "udp_load.inference.no_congestion") || has(c.Inferences, "udp_load.inference.not_held") {
		t.Errorf("inferences %v", keys(c.Inferences))
	}
	if tr := c.Node.Traffic; tr == nil || tr.SentBytes == 0 || tr.ReceivedBytes == 0 {
		t.Errorf("node traffic %+v", tr)
	}
	// Both ends' goroutines are gone: senders, readers, the node's tests.
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before+12 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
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
