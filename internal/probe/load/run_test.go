package load

import (
	"context"
	"flag"
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/memnet"
	"github.com/Lynthar/ConnVerifier/internal/node"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// memNode is a real node in memory: TLS, HTTP/2, the load endpoints, the data
// plane, the STAMP reflector and HTTP/3 on its own port, with no sockets.
type memNode struct {
	inv  protocol.Invite
	ln   *memnet.Listener
	pc   *memnet.PacketConn
	qc   *memnet.PacketConn // nil when started with -listen-quic off
	stop func()
}

func startNode(t *testing.T, lim node.InviteLimits, flags ...string) memNode {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "node")
	inv, err := node.CreateInvite(dir, "mem", []string{"192.0.2.10:7443"}, 7443, lim)
	if err != nil {
		t.Fatal(err)
	}
	var cfg node.Config
	fs := flag.NewFlagSet("node", flag.ContinueOnError)
	cfg.RegisterFlags(fs)
	fs.Parse(append([]string{"-state-dir", dir}, flags...))
	n := memNode{inv: inv, ln: memnet.NewListener(), pc: memnet.NewPacketConn("192.0.2.10:7443")}
	var qc net.PacketConn
	if !slices.Contains(flags, "off") {
		n.qc = memnet.NewPacketConn("192.0.2.10:7444")
		qc = n.qc
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		node.ServeOn(ctx, node.Sockets{TCP: n.ln, STAMP: n.pc, QUIC: qc}, cfg, "vtest")
		close(stopped)
	}()
	n.stop = func() { cancel(); <-stopped }
	t.Cleanup(n.stop)
	return n
}

// memConfig is a short run: 100 ms intervals, phases of at most 2 s and mb MB a direction.
// Validity limits are off: in memory the load is bound by this machine's CPU
// by construction, which is exactly what they would report.
func memConfig(n memNode, mb int64) Config {
	return Config{
		interval: 100 * time.Millisecond, phaseTime: 2 * time.Second, dirMB: mb,
		rate: 50, dialTimeout: 2 * time.Second,
		slipLimit: time.Second, cpuMax: 2,
		dial:    n.ln.Dial,
		dialUDP: func(context.Context, string) (net.Conn, error) { return n.pc.Dial(), nil },
		listenUDP: func(context.Context) (net.PacketConn, error) {
			if n.qc == nil {
				return nil, net.ErrClosed
			}
			return n.qc.Dial().PacketConn(), nil
		},
	}
}

func metric(c result.Check, id string) (result.Metric, bool) {
	i := slices.IndexFunc(c.Metrics, func(m result.Metric) bool { return m.ID == id })
	if i < 0 {
		return result.Metric{}, false
	}
	return c.Metrics[i], true
}

func value(t *testing.T, c result.Check, id string) float64 {
	t.Helper()
	m, ok := metric(c, id)
	if !ok || m.Value == nil {
		t.Fatalf("metric %s missing or without a value: %+v", id, m)
	}
	return *m.Value
}

func keys(c result.Check) []string {
	var k []string
	for _, g := range [][]result.Message{c.Inferences, c.NotProven, c.Warnings} {
		for _, m := range g {
			k = append(k, m.Key)
		}
	}
	if c.Error != nil {
		k = append(k, c.Error.Key)
	}
	return k
}

func waitGoroutines(t *testing.T, base int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > base {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<16)
			t.Fatalf("%d goroutines, %d before\n%s", runtime.NumGoroutine(), base, buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// limitRate bounds the path of the traffic-limit tests at 10 MB/s each way: in
// memory a phase stopping late moves as much as the CPU allows, and its 1 MB of
// tolerance is 100 ms at this rate.
const limitRate = 10e6

// Every phase runs against a real node and stops at its traffic limit, 2 MB a
// direction; what the client counted and what the node counted agree, and nothing
// is left running.
func TestPhasesStopAtTheTrafficLimit(t *testing.T) {
	base := runtime.NumGoroutine()
	n := startNode(t, node.DefaultInviteLimits)
	c, err := Run(context.Background(), throttle(memConfig(n, 2), n, newLink(limitRate), newLink(limitRate)), n.inv, "vtest", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("status %s %v", c.Status, keys(c))
	if c.Status == result.Error || c.Status == result.Invalid || c.Status == result.Unsupported {
		t.Fatalf("status %s %v", c.Status, keys(c))
	}
	if c.ElapsedMs < 1000 {
		t.Errorf("elapsed %d ms for three phases", c.ElapsedMs)
	}
	var client float64
	for _, p := range phases {
		b, limit := value(t, c, p.name+".bytes"), float64(p.directions())*2e6
		if b < limit || b > limit+1e6 {
			t.Errorf("%s moved %v bytes; want the %v-byte limit plus at most a chunk per connection", p.name, b, limit)
		}
		client += b
	}
	for _, id := range []string{"download.goodput", "upload.goodput", "bidirectional.goodput.download", "bidirectional.goodput.upload"} {
		if m, _ := metric(c, id); m.Value == nil || *m.Value <= 0 {
			t.Errorf("%s = %+v, want a positive goodput", id, m)
		}
	}
	tr := c.Node.Traffic
	if tr == nil || tr.LagTicks == 0 {
		t.Fatalf("node traffic %+v", tr)
	}
	// The node counts body bytes handed to and read from HTTP/2, this host bytes on
	// its sockets: what was in flight when a phase ended counts on the sender's side
	// only, so either may be ahead by that much.
	if node := float64(tr.SentBytes + tr.ReceivedBytes); node > client+4e6 || node < client-4e6 {
		t.Errorf("node counted %v bytes, client %v", node, client)
	}
	if why := stopReasons(c); len(why) > 0 && !slices.Equal(slices.Compact(slices.Clone(why)), []string{stopBudget}) {
		t.Errorf("stop reasons %v; the limit was -load-mb's, want %s", why, stopBudget)
	}
	n.stop()
	waitGoroutines(t, base)
}

// stopReasons lists the why of every load.inference.not_saturated in c.
func stopReasons(c result.Check) []string {
	var why []string
	for _, m := range c.Inferences {
		if m.Key == "load.inference.not_saturated" {
			why = append(why, m.Params["why"].(string))
		}
	}
	return why
}

// A grant smaller than -load-mb asks for sets the phases' limits; a phase that
// stops there says the node's grant ran out, so the reader asks the node's owner
// rather than raising -load-mb.
func TestASmallGrantStopsAtTheNodeBudget(t *testing.T) {
	lim := node.DefaultInviteLimits
	lim.MaxLoadBytes = 6_000_000 // under the 4 × 2 MB the client asks for
	n := startNode(t, lim)
	c, err := Run(context.Background(), memConfig(n, 2), n.inv, "vtest", nil)
	if err != nil {
		t.Fatal(err)
	}
	why := stopReasons(c)
	if c.Status == result.Error || c.Status == result.Invalid || len(why) == 0 {
		t.Fatalf("status %s %v; want phases stopped at the grant", c.Status, keys(c))
	}
	if !slices.Equal(slices.Compact(slices.Clone(why)), []string{stopNodeBudget}) {
		t.Errorf("stop reasons %v, want %s", why, stopNodeBudget)
	}
}

// The same phases over HTTP/3: every one stops at its traffic limit, both sides
// count alike, every QUIC connection is gone afterwards.
func TestQUICPhasesStopAtTheTrafficLimit(t *testing.T) {
	base := runtime.NumGoroutine()
	n := startNode(t, node.DefaultInviteLimits)
	c, err := RunQUIC(context.Background(), throttle(memConfig(n, 2), n, newLink(limitRate), newLink(limitRate)), n.inv, "vtest", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("status %s %v", c.Status, keys(c))
	if c.ID != "quic-load" || c.Path.Protocol != "quic" || c.Path.Node != "192.0.2.10:7444" || c.Params["method"] != quicMethod {
		t.Fatalf("id %s path %+v params %v", c.ID, c.Path, c.Params)
	}
	if c.Status == result.Error || c.Status == result.Invalid || c.Status == result.Unsupported {
		t.Fatalf("status %s %v", c.Status, keys(c))
	}
	var client float64
	for _, p := range phases {
		b, limit := value(t, c, p.name+".bytes"), float64(p.directions())*2e6
		if b < limit || b > limit+1e6 {
			t.Errorf("%s moved %v bytes; want the %v-byte limit plus at most a chunk per connection", p.name, b, limit)
		}
		client += b
	}
	for _, id := range []string{"download.goodput", "upload.goodput", "bidirectional.goodput.download", "bidirectional.goodput.upload"} {
		if m, _ := metric(c, id); m.Value == nil || *m.Value <= 0 {
			t.Errorf("%s = %+v, want a positive goodput", id, m)
		}
	}
	tr := c.Node.Traffic
	if tr == nil {
		t.Fatal("no node traffic")
	}
	// Both count body bytes: what was in flight when a phase ended was counted by
	// the sender only, so either side may be ahead by that much.
	if node := float64(tr.SentBytes + tr.ReceivedBytes); node > client+4e6 || node < client-4e6 {
		t.Errorf("node counted %v bytes, client %v", node, client)
	}
	n.stop()
	waitGoroutines(t, base)
}

// A node without HTTP/3 grants TCP when asked for QUIC; the check says so and
// moves nothing.
func TestNodeWithoutQUIC(t *testing.T) {
	n := startNode(t, node.DefaultInviteLimits, "-listen-quic", "off")
	c, _ := RunQUIC(context.Background(), memConfig(n, 2), n.inv, "vtest", nil)
	if c.Status != result.Unsupported || !slices.Contains(keys(c), "quic_load.unsupported.node_without_quic") {
		t.Fatalf("status %s %v", c.Status, keys(c))
	}
	if tr := c.Node.Traffic; tr != nil && tr.SentBytes+tr.ReceivedBytes > 0 {
		t.Fatalf("moved %+v", tr)
	}
}

// With every QUIC datagram dropped and STAMP answered, no phase measures and the
// result names QUIC as what failed.
func TestQUICBlocked(t *testing.T) {
	n := startNode(t, node.DefaultInviteLimits)
	n.qc.Out = func([]byte) [][]byte { return nil }
	c, _ := RunQUIC(context.Background(), memConfig(n, 2), n.inv, "vtest", nil)
	if c.Status != result.Error || !slices.Contains(keys(c), "quic_load.inference.blocked") {
		t.Fatalf("status %s %v", c.Status, keys(c))
	}
}

func TestNodeWithoutLoad(t *testing.T) {
	n := startNode(t, node.DefaultInviteLimits, "-max-load-sessions", "0")
	c, _ := Run(context.Background(), memConfig(n, 2), n.inv, "vtest", nil)
	if c.Status != result.Unsupported || !slices.Contains(keys(c), "load.unsupported.node_without_load") {
		t.Fatalf("status %s %v", c.Status, keys(c))
	}
}

func TestInterruptedBeforeTheFirstPhase(t *testing.T) {
	n := startNode(t, node.DefaultInviteLimits)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c, _ := Run(ctx, memConfig(n, 2), n.inv, "vtest", nil)
	if c.Status != result.Invalid || !slices.Contains(keys(c), "load.warning.interrupted") {
		t.Fatalf("status %s %v; an interrupt is not a node failure", c.Status, keys(c))
	}
}

// link is one direction of a bottleneck shared by every connection: a token
// bucket of rate bytes per second holding at most 10 ms of them.
type link struct {
	mu     sync.Mutex
	rate   float64
	tokens float64
	last   time.Time
	passed float64 // bytes so far
}

func newLink(rate float64) *link { return &link{rate: rate, last: time.Now()} }

func (l *link) wait(n int) {
	for {
		l.mu.Lock()
		now := time.Now()
		l.tokens = min(l.rate/100, l.tokens+now.Sub(l.last).Seconds()*l.rate)
		l.last = now
		if l.tokens >= float64(n) || l.tokens >= l.rate/100 {
			l.tokens -= float64(n)
			l.passed += float64(n)
			l.mu.Unlock()
			return
		}
		need := time.Duration((float64(n) - l.tokens) / l.rate * float64(time.Second))
		l.mu.Unlock()
		time.Sleep(need)
	}
}

func (l *link) total() float64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.passed
}

// throttled passes a connection's bytes through the two directions of a link.
type throttled struct {
	net.Conn
	down, up *link
}

func (c *throttled) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p[:min(len(p), 4096)])
	c.down.wait(n)
	return n, err
}

func (c *throttled) Write(p []byte) (int, error) {
	var done int
	for len(p) > 0 {
		k := min(len(p), 4096)
		c.up.wait(k)
		n, err := c.Conn.Write(p[:k])
		done += n
		if err != nil {
			return done, err
		}
		p = p[k:]
	}
	return done, nil
}

// Behind a 4 MB/s bottleneck each way, goodput settles at the bottleneck less
// framing and the probes' share, and the result says so with high confidence.
// The ceiling is tight: counting above the socket overstated uploads by 6%.
func TestGoodputSettlesAtTheBottleneck(t *testing.T) {
	if testing.Short() {
		t.Skip("runs for about twenty seconds")
	}
	base := runtime.NumGoroutine()
	t.Cleanup(func() { waitGoroutines(t, base) })
	settleAtTheBottleneck(t, Run)
}

// settleAtTheBottleneck runs a load check behind a link and holds the goodput of
// each direction to what the link passed: its full rate, unless this host was too
// short of CPU to fill it, as shared CI machines can be.
func settleAtTheBottleneck(t *testing.T, run func(context.Context, Config, protocol.Invite, string, []result.Check) (result.Check, error)) result.Check {
	t.Helper()
	const rate = 4e6
	n := startNode(t, node.DefaultInviteLimits)
	down, up := newLink(rate), newLink(rate)
	cfg := throttle(memConfig(n, 100), n, down, up)
	// The node reports upload progress every 50 ms per stream: an interval needs
	// several reports, or the counts per interval jump by whole reports.
	cfg.interval, cfg.phaseTime = 250*time.Millisecond, 5*time.Second
	var rates []progress.Event
	var ticks []linkTick
	ctx := progress.With(t.Context(), func(e progress.Event) {
		rates = append(rates, e)
		ticks = append(ticks, linkTick{time.Now(), map[string]float64{"download": down.total(), "upload": up.total()}[e.Direction]})
	})
	c, err := run(ctx, cfg, n.inv, "vtest", nil)
	if err != nil {
		t.Fatal(err)
	}
	checkPhaseRates(t, c, rates)
	t.Logf("status %s %v", c.Status, keys(c))
	for _, dir := range []string{"download", "upload"} {
		m, _ := metric(c, dir+".goodput")
		conf := value(t, c, dir+".goodput.confidence")
		from := slices.IndexFunc(rates, func(e progress.Event) bool { return e.Direction == dir })
		least, most := linkRates(ticks[from : from+phaseLen(rates[from:])])
		t.Logf("%s.goodput %v Mbit/s at least %v, confidence %v; the link passed %.1f to %.1f", dir, *m.Value, m.AtLeast, conf, least, most)
		if got := *m.Value; got < 0.9*least || got > 1.02*most {
			t.Errorf("%s.goodput = %v Mbit/s; want what the link passed less framing and probes; per interval %s", dir, got, phaseRates(rates[from:]))
		}
		if least < 0.97*rate*8/1e6 {
			t.Logf("%s: this host did not fill the link, so the phase need not have settled", dir)
		} else if conf != result.High || m.AtLeast {
			t.Errorf("%s.goodput: confidence %v, at least %v; want settled", dir, conf, m.AtLeast)
		}
	}
	return c
}

// linkTick is what a direction of the link had passed when an interval's rate came.
type linkTick struct {
	at     time.Time
	passed float64
}

// linkRates is the least and the greatest rate, in Mbit/s, at which the link passed
// bytes over any mad intervals of a phase in a row: a phase's goodput is a mean over
// at least that many.
func linkRates(ticks []linkTick) (least, most float64) {
	for i := mad; i < len(ticks); i++ {
		a, b := ticks[i-mad], ticks[i]
		r := (b.passed - a.passed) * 8 / 1e6 / b.at.Sub(a.at).Seconds()
		if i == mad || r < least {
			least = r
		}
		most = max(most, r)
	}
	return least, most
}

// throttle puts cfg's TCP and QUIC connections behind the two directions of a link.
func throttle(cfg Config, n memNode, down, up *link) Config {
	cfg.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := n.ln.Dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &throttled{Conn: c, down: down, up: up}, nil
	}
	cfg.listenUDP = func(context.Context) (net.PacketConn, error) {
		return &throttledPacket{PacketConn: n.qc.Dial().PacketConn(), down: down, up: up}, nil
	}
	return cfg
}

// throttledPacket passes a QUIC socket's datagrams through the two directions
// of a link.
type throttledPacket struct {
	net.PacketConn
	down, up *link
}

func (c *throttledPacket) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	c.down.wait(n)
	return n, addr, err
}

func (c *throttledPacket) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.up.wait(len(p))
	return c.PacketConn.WriteTo(p, addr)
}

// The same bottleneck under HTTP/3: goodput, counted as body bytes, settles at
// the bottleneck less QUIC's framing and the probes' share.
func TestQUICGoodputSettlesAtTheBottleneck(t *testing.T) {
	if testing.Short() {
		t.Skip("runs for about twenty seconds")
	}
	c := settleAtTheBottleneck(t, RunQUIC)
	for _, p := range []string{"download", "upload"} {
		if m, _ := metric(c, p+".rpm"); m.Value == nil {
			t.Errorf("%s.rpm = %+v; want foreign and self probes over QUIC", p, m)
		}
	}
	for _, id := range []string{"download.sender_loss", "bidirectional.sender_loss.download"} {
		if m, _ := metric(c, id); m.Value == nil || m.Samples == 0 {
			t.Errorf("%s = %+v; want what the node's QUIC downloads sent, as it reported", id, m)
		}
	}
}

// phaseLen counts the events of the phase that starts events and loads one
// direction alone: the bidirectional phase alternates.
func phaseLen(events []progress.Event) int {
	n := slices.IndexFunc(events, func(e progress.Event) bool { return e.Direction != events[0].Direction })
	if n < 0 {
		return len(events)
	}
	return n
}

// phaseRates lists in Mbit/s the rate of each interval of that phase.
func phaseRates(events []progress.Event) string {
	var b strings.Builder
	for _, e := range events[:phaseLen(events)] {
		fmt.Fprintf(&b, " %.1f", e.BitsPerSecond/1e6)
	}
	return "[" + strings.TrimSpace(b.String()) + "]"
}

func checkPhaseRates(t *testing.T, c result.Check, events []progress.Event) {
	t.Helper()
	var dirs []string
	positive := make(map[string]bool)
	for _, e := range events {
		if e.Kind != progress.Rate || e.Check != c.ID || e.Family != c.Path.Family || e.BitsPerSecond < 0 {
			t.Fatalf("rate event %+v for %s on %s", e, c.ID, c.Path.Family)
		}
		dirs = append(dirs, e.Direction)
		if e.BitsPerSecond > 0 {
			positive[e.Direction] = true
		}
	}
	i := 0
	for _, dir := range []string{"download", "upload"} {
		start := i
		for i < len(dirs) && dirs[i] == dir {
			i++
		}
		if i == start || !positive[dir] {
			t.Fatalf("missing %s phase or positive rate: %v", dir, events)
		}
	}
	if i == len(dirs) || (len(dirs)-i)%2 != 0 {
		t.Fatalf("incomplete bidirectional phase: %v", dirs)
	}
	for ; i < len(dirs); i += 2 {
		if dirs[i] != "download" || dirs[i+1] != "upload" {
			t.Fatalf("bidirectional tick: %v", dirs[i:i+2])
		}
	}
}
