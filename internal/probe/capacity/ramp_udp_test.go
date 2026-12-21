package capacity

import (
	"bytes"
	"context"
	"flag"
	"math/rand/v2"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/memnet"
	"github.com/Lynthar/ConnVerifier/internal/node"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// startUDPNode runs an in-memory node with a STAMP socket and an invite whose
// UDP port is udpPort (0: none).
func startUDPNode(t *testing.T, udpPort int, stamp bool) memNode {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "node")
	inv, err := node.CreateInvite(dir, "mem", []string{"192.0.2.10:7443"}, udpPort, node.DefaultInviteLimits)
	if err != nil {
		t.Fatal(err)
	}
	var cfg node.Config
	fs := flag.NewFlagSet("node", flag.ContinueOnError)
	cfg.RegisterFlags(fs)
	if err := fs.Parse([]string{"-state-dir", dir}); err != nil {
		t.Fatal(err)
	}
	ln := memnet.NewListener()
	sk := node.Sockets{TCP: ln}
	var pc *memnet.PacketConn
	if stamp {
		pc = memnet.NewPacketConn("192.0.2.10:7443")
		sk.STAMP = pc
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { node.ServeOn(ctx, sk, cfg, "vtest"); close(stopped) }()
	n := memNode{invite: inv.Encode(), dial: ln.Dial, stop: func() { cancel(); <-stopped }}
	n.pc = pc
	return n
}

// udpPath is a path in front of the node's UDP socket: past limit mappings at
// once, new ones get no answer (or, with evict, the oldest goes silent), and
// loss drops that share of what the client sends.
type udpPath struct {
	mu    sync.Mutex
	pc    *memnet.PacketConn
	limit int
	evict bool
	loss  float64
	live  []*udpPathConn
}

type udpPathConn struct {
	net.Conn
	p    *udpPath
	dead atomic.Bool
	once sync.Once
}

func (c *udpPathConn) Write(b []byte) (int, error) {
	if c.dead.Load() || rand.Float64() < c.p.loss {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func (c *udpPathConn) Close() error {
	c.once.Do(func() {
		c.p.mu.Lock()
		for i, v := range c.p.live {
			if v == c {
				c.p.live = append(c.p.live[:i], c.p.live[i+1:]...)
				break
			}
		}
		c.p.mu.Unlock()
	})
	return c.Conn.Close()
}

func (p *udpPath) dial(context.Context, netip.AddrPort, string) (net.Conn, error) {
	c := &udpPathConn{Conn: p.pc.Dial(), p: p}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.limit == 0 || len(p.live) < p.limit:
		p.live = append(p.live, c)
	case p.evict:
		p.live[0].dead.Store(true)
		p.live = append(p.live[1:], c)
	default:
		c.dead.Store(true) // the path keeps no state for it: nothing gets through
	}
	return c, nil
}

func memUDPRamp(n memNode, path *udpPath, max int) (RampConfig, protocol.Invite) {
	inv, _ := protocol.ParseInvite(n.invite)
	cfg := DefaultRamp()
	cfg.Max, cfg.Rate = max, 500
	cfg.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := n.dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return onClient{c}, nil
	}
	if path != nil {
		path.pc = n.pc
		cfg.dialUDP = path.dial
	}
	cfg.heartbeat, cfg.reply = 200*time.Millisecond, 20*time.Millisecond
	return cfg, inv
}

func TestRunUDPAgainstNode(t *testing.T) {
	for _, tt := range []struct {
		name    string
		limit   int
		evict   bool
		loss    float64
		max     int
		status  result.Status
		reason  string
		count   float64
		atLeast bool
	}{
		{"the path's limit", 30, false, 0, 200, result.Pass, "network", 30, false},
		{"the path's limit with loss", 30, false, 0.02, 200, result.Pass, "network", 30, false},
		{"the ceiling", 0, false, 0, 15, result.Pass, "ceiling", 15, true},
		{"old mappings pushed out", 30, true, 0, 200, result.Warn, "eviction", 30, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := runtime.NumGoroutine()
			n := startUDPNode(t, 7443, true)
			path := &udpPath{limit: tt.limit, evict: tt.evict, loss: tt.loss}
			cfg, inv := memUDPRamp(n, path, tt.max)
			c, err := RunUDP(t.Context(), cfg, inv, "vtest")
			n.stop()
			if err != nil {
				t.Fatal(err)
			}
			if c.Status != tt.status || len(c.Inferences) == 0 || c.Inferences[0].Key != "udp_capacity.limit."+tt.reason {
				t.Fatalf("status %s, inferences %v, error %+v", c.Status, c.Inferences, c.Error)
			}
			m := c.Metrics[0]
			if m.ID != "mappings.max" || m.Value == nil || *m.Value != tt.count || m.AtLeast != tt.atLeast {
				t.Fatalf("mappings.max = %+v", m)
			}
			if c.Node.LoadEnd == nil || c.Node.LoadEnd.Sessions != 0 {
				t.Fatalf("session not released: %+v", c.Node.LoadEnd)
			}
			waitGoroutines(t, base)
		})
	}
}

func TestRunUDPUnsupported(t *testing.T) {
	for _, tt := range []struct {
		name    string
		udpPort int
		stamp   bool
		key     string
	}{
		{"invite without a UDP port", 0, true, "udp_capacity.unsupported.invite_without_udp"},
		{"node without echo", 7443, false, "udp_capacity.unsupported.node_without_echo"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := startUDPNode(t, tt.udpPort, tt.stamp)
			defer n.stop()
			cfg, inv := memUDPRamp(n, nil, 10)
			c, err := RunUDP(t.Context(), cfg, inv, "vtest")
			if err != nil {
				t.Fatal(err)
			}
			if c.Status != result.Unsupported || len(c.Warnings) != 1 || c.Warnings[0].Key != tt.key {
				t.Fatalf("status %s warnings %v", c.Status, c.Warnings)
			}
		})
	}
}

// What the node dropped of the echoes moves a path limit onto the node, and the
// node's descriptors, which UDP mappings do not use there, do not.
func TestUDPRampAttribution(t *testing.T) {
	cfg := DefaultRamp()
	cfg.Max = 100
	s := rampSnapshot{snapshot: snapshot{connects: 60, active: 60}, stop: limitNetwork}
	for _, tt := range []struct {
		name   string
		end    protocol.StampCounts
		fd     int
		reason rampLimit
		status result.Status
	}{
		{"over the rate", protocol.StampCounts{OverRate: 7}, 0, limitNodeRate, result.Warn},
		{"another address", protocol.StampCounts{OtherAddr: 3}, 0, limitOtherAddr, result.Warn},
		{"node descriptors", protocol.StampCounts{}, 70, limitNetwork, result.Pass},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp := rampSession(cfg)
			resp.Node.FDLimit = tt.fd
			c := newRampCheck(udpKind, cfg, "192.0.2.10:7443", "tokyo-test")
			finishRampCheck(&c, udpKind, cfg, s, nil, resp, &protocol.SessionEnd{Stamp: &tt.end})
			if c.Status != tt.status || c.Inferences[0].Key != "udp_capacity.limit."+string(tt.reason) {
				t.Fatalf("status %s inferences %v", c.Status, c.Inferences)
			}
			if tt.reason != limitNetwork && c.Inferences[0].Params["dropped"] == nil {
				t.Fatalf("no count of what the node dropped: %v", c.Inferences[0])
			}
		})
	}
}

func goldenUDPRamp() result.Run {
	cfg := DefaultRamp()
	s := rampSnapshot{
		snapshot: snapshot{connects: 1980, active: 1980, host: hostLimits{fdLimit: 8192, ephemeralPorts: 16384}},
		stop:     limitNetwork, timeouts: 23, unreachable: 1, confirmation: rampConfirmation{initial: 1980}, peak: 1980,
		finalRate: 200, portsUsed: 2004, rampTime: 15 * time.Second,
	}
	h := newRttHistogram()
	for i := range 5940 {
		h.Record(time.Duration(20+i%16) * time.Millisecond)
	}
	resp := rampSession(cfg)
	resp.Granted.StampRate = 4600
	resp.Stamp = &protocol.StampGrant{SSID: 7}
	end := &protocol.SessionEnd{
		Node:  protocol.NodeInfo{Load: protocol.Load{Connections: 12, MaxConnections: 20000, UptimeS: 86433}},
		Stamp: &protocol.StampCounts{Received: 13896},
	}
	c := newRampCheck(udpKind, cfg, "192.0.2.10:7443", "tokyo-test")
	finishRampCheck(&c, udpKind, cfg, s, h, resp, end)
	c.ElapsedMs = 48000
	return syntheticRun(c)
}

func TestUDPRampResultGolden(t *testing.T) {
	run := goldenUDPRamp()
	checkResultGolden(t, "udp", run)
	c := run.Checks[0]
	if c.ID != UDPID || c.MethodVersion != UDPMethodVersion || c.Path.Protocol != "udp" || c.Params["local_addrs"] != nil ||
		metric(t, c, "opens") != 2004 || metric(t, c, "mappings.max") != 1980 {
		t.Fatalf("udp counts or identity: %+v", c)
	}
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := report.Text(&b, run, cat); err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(b.String(), "{}") || strings.Contains(b.String(), "metric.") {
			t.Errorf("%s: unresolved text in %s", lang, b.String())
		}
	}
}

// An answer to an earlier request of the exchange holds the mapping, and so does
// one in the grace after the last; each counts as late.
func TestUDPExchangeLateAnswers(t *testing.T) {
	const reply = 40 * time.Millisecond
	for _, tt := range []struct {
		name     string
		answer   int // which request gets an answer, from 1
		delay    time.Duration
		grace    time.Duration
		want     outcome
		wantLate uint64
	}{
		{"prompt", 1, 0, 0, opened, 0},
		{"first answered during the second", 1, 3 * reply / 2, 0, opened, 1},
		{"last answered in the grace", 3, 3 * reply / 2, reply, opened, 1},
		{"last answered after its wait, no grace", 3, 3 * reply / 2, 0, netTimeout, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			key := protocol.EchoKey(make([]byte, 32))
			client, far := net.Pipe()
			defer client.Close()
			defer far.Close()
			go func() {
				var b [protocol.HoldLen]byte
				for n := 1; ; n++ {
					if _, err := far.Read(b[:]); err != nil {
						return
					}
					req, err := protocol.ParseHold(b[:], key)
					if err != nil || n != tt.answer {
						continue
					}
					go func() {
						time.Sleep(tt.delay)
						r := protocol.Hold{Kind: protocol.HoldEchoReply, SSID: req.SSID, Seq: req.Seq}.Marshal(key)
						far.Write(r[:])
					}()
				}
			}()
			p := &udpRamp{key: key, ssid: 7, reply: reply, rtt: newRttHistogram()}
			got, err := p.exchange(context.Background(), &udpUnit{conn: client}, tt.grace)
			if got != tt.want || err != nil {
				t.Fatalf("exchange = %v, %v; want %v", got, err, tt.want)
			}
			if late := p.late.Load(); late != tt.wantLate {
				t.Fatalf("late = %d, want %d", late, tt.wantLate)
			}
		})
	}
}
