package idle

import (
	"bytes"
	"context"
	"flag"
	"net"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/memnet"
	"github.com/Lynthar/ConnVerifier/internal/node"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

type memNode struct {
	cfg  Config
	inv  protocol.Invite
	sess *nodeclient.Session
	pc   *memnet.PacketConn
}

func startNode(t *testing.T, stampRate int) *memNode {
	t.Helper()
	const addr = "192.0.2.10:7443"
	dir := filepath.Join(t.TempDir(), "node")
	inv, err := node.CreateInvite(dir, "mem", []string{addr}, 7443, node.DefaultInviteLimits)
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
	pc := memnet.NewPacketConn(addr)
	ctx, stop := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- node.ServeOn(ctx, node.Sockets{TCP: ln, STAMP: pc}, cfg, "v-node") }()
	t.Cleanup(func() {
		stop()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	})
	req := protocol.SessionRequest{Check: protocol.CheckStability, Want: protocol.Limits{
		Connections: 48, DialRate: 1000, DurationS: 300, IdleTimeoutS: 180, StampRate: stampRate,
	}}
	sess, err := nodeclient.Open(t.Context(), inv, ln.Dial, time.Second, "v-client", req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sess.End() })
	return &memNode{inv: inv, sess: sess, pc: pc, cfg: Config{
		Until: time.Now().Add(2 * time.Minute), DialTimeout: time.Second,
		ladder: []time.Duration{time.Second, 2 * time.Second}, tcpWait: time.Second, udpWait: time.Second,
		dial: ln.Dial, dialUDP: func(context.Context, string) (net.Conn, error) { return pc.Dial(), nil },
	}}
}

func (n *memNode) measure(ctx context.Context) (result.Check, result.Check) {
	return Measure(ctx, n.cfg, n.sess, n.inv, "ipv4")
}

func (n *memNode) record(t *testing.T) protocol.IdleResponse {
	t.Helper()
	r, err := n.sess.Idle(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAllSurvive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := startNode(t, 10)
		tcp, udp := n.measure(t.Context())
		for _, c := range []result.Check{tcp, udp} {
			if c.Status != result.Pass || len(c.NotProven) != 0 || !wantMetric(t, c, "idle.survived", 2000).AtLeast {
				t.Fatalf("%s: %s, warnings %v, not proven %v", c.ID, c.Status, c.Warnings, c.NotProven)
			}
			wantMetric(t, c, "rungs", 2)
			wantMetric(t, c, "rungs.lost", 0)
			if c.ElapsedMs < 2000 || c.Node.Version != "v-node" ||
				c.Path.Family != "ipv4" || c.Path.Node != n.sess.Addr || c.Params["max_idle_ms"] != int64(2000) {
				t.Fatalf("wrong timing, parameters or node on %+v", c)
			}
		}
		synctest.Wait()
		r := n.record(t)
		if len(r.TCP) != 2 || len(r.UDP) != 2 || r.Client == n.record(t).Client {
			t.Fatalf("missing records or a reused control connection: %+v", r)
		}
		for _, p := range r.TCP {
			if p.Outcome != protocol.IdleAcked {
				t.Errorf("unacknowledged probe: %+v", p)
			}
		}
		for _, p := range r.UDP {
			if p.Requests != 1 {
				t.Errorf("extra HOLD request: %+v", p)
			}
		}
	})
}

// The node's write reaches the pipe even when the path discards it. A later
// read on that connection still blocks until the client's deadline.
type idleDropConn struct {
	net.Conn
	cutoff time.Duration
	drop   bool
}

func (c *idleDropConn) Write(b []byte) (int, error) {
	if len(b) > 0 && b[0] == byte(protocol.TypeIdle) {
		f, err := protocol.ReadFrame(bytes.NewReader(b))
		if err == nil && time.Duration(f.IdleTimeoutMs)*time.Millisecond >= c.cutoff {
			c.drop = true
		}
	}
	return c.Conn.Write(b)
}

func (c *idleDropConn) Read(b []byte) (int, error) {
	if !c.drop {
		return c.Conn.Read(b)
	}
	for {
		if _, err := c.Conn.Read(b); err != nil {
			return 0, err
		}
	}
}

func (n *memNode) dropIdle(tcp, udp time.Duration) {
	dial := n.cfg.dial
	n.cfg.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &idleDropConn{Conn: c, cutoff: tcp}, nil
	}
	key := protocol.HoldKey(n.sess.Secret)
	var mappings sync.Map // client port to last acknowledged request
	n.pc.Out = func(b []byte) [][]byte {
		p, err := protocol.ParseHold(b, key)
		if err == nil {
			port := p.Addr.Port()
			switch p.Kind {
			case protocol.HoldAck:
				mappings.Store(port, time.Now())
			case protocol.HoldProbe:
				at, ok := mappings.Load(port)
				if !ok || time.Since(at.(time.Time)) >= udp {
					return nil
				}
			}
		}
		return [][]byte{b}
	}
}

func TestRefineEachProtocolOnItsFirstLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := startNode(t, 10)
		n.cfg.ladder = []time.Duration{time.Second, 8 * time.Second, 22 * time.Second, 43 * time.Second}
		n.cfg.Until = time.Now().Add(48 * time.Second)
		n.dropIdle(5*time.Second, 12*time.Second)
		tcp, udp := n.measure(t.Context())
		for _, c := range []result.Check{tcp, udp} {
			if c.Status != result.Pass {
				t.Fatalf("%s: %s %v", c.ID, c.Status, c.Warnings)
			}
			wantMetric(t, c, "rungs", 10)
			wantMetric(t, c, "rungs.invalid", 0)
		}
		wantMetric(t, tcp, "idle.survived", 4000)
		wantMetric(t, tcp, "idle.lost", 5000)
		wantMetric(t, tcp, "rungs.lost.silent", 6)
		wantMetric(t, udp, "idle.survived", 10000)
		wantMetric(t, udp, "idle.lost", 12000)
		seqs := map[uint64]bool{}
		r := n.record(t)
		for _, p := range r.TCP {
			seqs[p.Seq] = true
		}
		for _, p := range r.UDP {
			seqs[uint64(p.Seq)] = true
		}
		if len(seqs) != 20 {
			t.Fatalf("the two rounds did not use 20 distinct sequences: %+v", r)
		}
	})
}

func TestRefinementNeedsTimeForTheUpperRung(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := startNode(t, 10)
		n.cfg.ladder = []time.Duration{time.Second, 8 * time.Second}
		n.cfg.Until = time.Now().Add(17 * time.Second)
		n.dropIdle(5*time.Second, 5*time.Second)
		tcp, udp := n.measure(t.Context())
		for _, c := range []result.Check{tcp, udp} {
			wantMetric(t, c, "rungs", 2)
			wantMetric(t, c, "idle.survived", 1000)
			wantMetric(t, c, "idle.lost", 8000)
		}
	})
}

func TestMaxIdleLimitsBothRounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := startNode(t, 10)
		n.cfg.ladder = []time.Duration{time.Second, 8 * time.Second, 15 * time.Second}
		n.cfg.MaxIdle = 8 * time.Second
		n.dropIdle(5*time.Second, 5*time.Second)
		tcp, udp := n.measure(t.Context())
		for _, c := range []result.Check{tcp, udp} {
			wantMetric(t, c, "rungs", 8) // two first-round rungs and six subdivisions
			if c.Params["max_idle_ms"] != n.cfg.MaxIdle.Milliseconds() {
				t.Errorf("%s longest rung: %v", c.ID, c.Params["max_idle_ms"])
			}
		}
	})
}

func TestRungsInclude25Minutes(t *testing.T) {
	if !slices.Contains(Rungs[:], 25*time.Minute) {
		t.Fatal("missing 25-minute rung")
	}
}

func TestOnlyOpensSelectedRungs(t *testing.T) {
	for _, id := range []string{TCPID, UDPID} {
		t.Run(id, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := startNode(t, 10)
				n.cfg.Only = id
				tcp, udp := n.measure(t.Context())
				r := n.record(t)
				selected, other := tcp, udp
				probed, skipped := len(r.TCP), len(r.UDP)
				if id == UDPID {
					selected, other = udp, tcp
					probed, skipped = len(r.UDP), len(r.TCP)
				}
				if selected.Status != result.Pass || other.ID != "" || probed != 2 || skipped != 0 {
					t.Fatalf("%s: checks %s/%s, node saw %d selected and %d unselected rungs", id, tcp.Status, udp.Status, probed, skipped)
				}
			})
		})
	}
}

func TestNodeCloseIsInvalid(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := startNode(t, 10)
		// Only UDP's reply wait fits in the node's 180-second idle grant.
		n.cfg.ladder = []time.Duration{151 * time.Second}
		n.cfg.Until = time.Now().Add(160 * time.Second)
		tcp, udp := n.measure(t.Context())
		wantMetric(t, tcp, "rungs.invalid.node_closed", 1)
		wantMetric(t, tcp, "rungs.lost", 0)
		wantMetric(t, udp, "idle.survived", 151000)
	})
}

func TestFirstRoundBudgetAndUDPGrant(t *testing.T) {
	for _, tt := range []struct {
		name        string
		duration    time.Duration
		port, stamp int
		tcp, udp    int
		udpReason   string
	}{
		{"too short for either", 27 * time.Second, 7443, 10, 0, 0, "idle.warning.too_short"},
		{"only UDP fits", 43 * time.Second, 7443, 10, 0, 2, ""},
		{"TCP fits exactly", 50 * time.Second, 7443, 10, 1, 2, ""},
		{"invite has no port", time.Minute, 0, 10, 1, 0, "udp_idle.unsupported.invite_without_udp"},
		{"no STAMP grant", time.Minute, 7443, 0, 1, 0, "udp_idle.unsupported.node_without_stamp"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := startNode(t, tt.stamp)
				n.inv.UDPPort = tt.port
				n.cfg.ladder, n.cfg.tcpWait, n.cfg.udpWait = nil, 0, 0
				n.cfg.Until = time.Now().Add(tt.duration)
				tcp, udp := n.measure(t.Context())
				wantMetric(t, tcp, "rungs", float64(tt.tcp))
				wantMetric(t, udp, "rungs", float64(tt.udp))
				if tt.tcp == 0 && (tcp.Status != result.Invalid || !hasMessage(tcp.Warnings, "idle.warning.too_short")) {
					t.Errorf("TCP: %s %v", tcp.Status, tcp.Warnings)
				}
				if tt.udpReason != "" && !hasMessage(udp.Warnings, tt.udpReason) {
					t.Errorf("UDP: %s %v", udp.Status, udp.Warnings)
				}
			})
		})
	}
}

func TestHoldRetriesAndAuthentication(t *testing.T) {
	for _, tt := range []struct {
		name     string
		badAcks  uint32
		badProbe bool
		budget   time.Duration
		outcome  outcome
	}{
		{"fourth ACK starts the idle wait", 3, false, time.Minute, survived},
		{"no valid ACK", 4, false, time.Minute, unanswered},
		{"no valid probe", 0, true, time.Minute, lost},
		{"retries use up the remaining time", 3, false, 7500 * time.Millisecond, interrupted},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := startNode(t, 10)
				n.cfg.ladder = []time.Duration{6 * time.Second}
				n.cfg.Until = time.Now().Add(tt.budget)
				key := protocol.HoldKey(n.sess.Secret)
				var acks atomic.Uint32
				n.pc.Out = func(b []byte) [][]byte {
					p, err := protocol.ParseHold(b, key)
					badAck := p.Kind == protocol.HoldAck && acks.Add(1) <= tt.badAcks
					badProbe := p.Kind == protocol.HoldProbe && tt.badProbe
					if err != nil || (!badAck && !badProbe) {
						return [][]byte{b}
					}
					badMAC := slices.Clone(b)
					badMAC[len(badMAC)-1] ^= 1
					p.Seq++
					wrong := p.Marshal(key)
					return [][]byte{wrong[:], badMAC, append(b, 0)}
				}
				_, udp := n.measure(t.Context())
				switch tt.outcome {
				case survived:
					wantMetric(t, udp, "idle.survived", 6000)
				case lost:
					wantMetric(t, udp, "idle.lost", 6000)
				default:
					wantMetric(t, udp, "rungs.invalid."+string(tt.outcome), 1)
					wantMetric(t, udp, "rungs.lost", 0)
				}
				r := n.record(t)
				if len(r.UDP) != 1 || r.UDP[0].Requests != min(int(tt.badAcks)+1, protocol.MaxHoldRequests) {
					t.Fatalf("HOLD records: %+v", r.UDP)
				}
			})
		})
	}
}

func TestCancelPreservesCompletedRungs(t *testing.T) {
	base := runtime.NumGoroutine()
	synctest.Test(t, func(t *testing.T) {
		n := startNode(t, 10)
		n.cfg.ladder = []time.Duration{time.Second, time.Minute}
		n.dropIdle(time.Second, time.Second)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		time.AfterFunc(3*time.Second, cancel)
		start := time.Now()
		tcp, udp := n.measure(ctx)
		if elapsed := time.Since(start); elapsed > 4*time.Second {
			t.Fatalf("took %s after cancellation at 3s", elapsed)
		}
		for _, c := range []result.Check{tcp, udp} {
			wantMetric(t, c, "rungs.lost", 1)
			wantMetric(t, c, "rungs.invalid.interrupted", 1)
			if !hasMessage(c.NotProven, "idle.not_proven.no_record") {
				t.Errorf("%s: missing reconciliation note", c.ID)
			}
		}
	})
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > base {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines after cancellation and cleanup, started with %d", runtime.NumGoroutine(), base)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
