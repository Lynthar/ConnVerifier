package ports

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/memnet"
	"github.com/Lynthar/ConnVerifier/internal/node"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

var nodeIP = netip.MustParseAddr("192.0.2.10")

// clientIP is the local address the control connections here report; every probe
// must leave from it.
var clientIP = netip.MustParseAddr("192.0.2.200")

// onClientIP is a pipe end that reports clientIP as its local address, as a real
// control connection reports the address it left from.
type onClientIP struct{ net.Conn }

func (onClientIP) LocalAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(clientIP, 40000))
}

// memNode is a real node in memory with port probes on 7445: every port a
// client dials reaches its probe listener, as a redirect would send it there.
type memNode struct {
	inv     protocol.Invite
	ln      *memnet.Listener
	portsLn *memnet.Listener
	portsPC *memnet.PacketConn
}

func startNode(t *testing.T, ports bool) memNode {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "node")
	lim := node.DefaultInviteLimits
	lim.MaxPortRate = protocol.MaxPortRate
	inv, err := node.CreateInvite(dir, "mem", []string{"192.0.2.10:7443"}, 0, lim)
	if err != nil {
		t.Fatal(err)
	}
	var cfg node.Config
	fs := flag.NewFlagSet("node", flag.ContinueOnError)
	cfg.RegisterFlags(fs)
	fs.Parse([]string{"-state-dir", dir, "-ports-exclude", "22"})
	n := memNode{inv: inv, ln: memnet.NewListener(), portsLn: memnet.NewListener(), portsPC: memnet.NewPacketConn("192.0.2.10:7445")}
	sk := node.Sockets{TCP: n.ln}
	if ports {
		sk.PortsTCP, sk.PortsUDP, sk.PortsPort = n.portsLn, n.portsPC, 7445
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { node.ServeOn(ctx, sk, cfg, "vtest"); close(stopped) }()
	t.Cleanup(func() { cancel(); <-stopped })
	return n
}

// path is what lies between the client and the node: the TCP ports it drops,
// resets, answers itself or rewrites, and the UDP ports whose probes or replies
// it drops.
type path struct {
	drop, reset, intercept map[uint16]bool
	rewrite                map[uint16]uint16
	dropOut, dropBack      map[uint16]bool
}

func (n memNode) config(p path, ports string) Config {
	timing := fastTiming()
	cfg := Config{rate: 3000, states: 1 << 20, ports: ports, dialTimeout: 5 * time.Second, timing: &timing}
	cfg.controlDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := n.ln.Dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return onClientIP{c}, nil
	}
	cfg.dial = func(ctx context.Context, local netip.AddrPort, remote string, _ time.Duration) (net.Conn, error) {
		if local.Addr() != clientIP {
			return nil, fmt.Errorf("probe from %v", local)
		}
		ap := netip.MustParseAddrPort(remote)
		port := ap.Port()
		switch {
		case p.drop[port]:
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
		case p.reset[port]:
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: refusedErrno()}
		case p.intercept[port]:
			c, s := net.Pipe()
			go func() { s.Read(make([]byte, 64)); s.Close() }()
			return c, nil
		case p.rewrite[port] != 0:
			remote = net.JoinHostPort(ap.Addr().String(), strconv.Itoa(int(p.rewrite[port])))
		}
		return n.portsLn.Dial(ctx, "tcp", remote)
	}
	cfg.listenUDP = func(_ context.Context, local netip.Addr) (net.PacketConn, error) {
		if local != clientIP {
			return nil, fmt.Errorf("probes from %v", local)
		}
		return &udpPath{PacketConn: n.portsPC.Dial().PacketConn(), p: p}, nil
	}
	return cfg
}

// udpPath carries datagrams the way a path with a redirect behind it would: a
// reply comes back from the port its probe went to.
type udpPath struct {
	net.PacketConn
	p path
}

func (u *udpPath) WriteTo(b []byte, a net.Addr) (int, error) {
	if u.p.dropOut[uint16(a.(*net.UDPAddr).Port)] {
		return len(b), nil
	}
	return u.PacketConn.WriteTo(b, a)
}

func (u *udpPath) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, err := u.PacketConn.ReadFrom(b)
		if err != nil || n != protocol.PortProbeLen {
			return n, a, err
		}
		port := binary.BigEndian.Uint16(b[6:8])
		if u.p.dropBack[port] {
			continue
		}
		return n, net.UDPAddrFromAddrPort(netip.AddrPortFrom(nodeIP, port)), nil
	}
}

// refusedErrno is what a dial answered by a reset fails with here; package syscall's
// ECONNREFUSED on Windows is Go's own number, not Winsock's.
func refusedErrno() error {
	if runtime.GOOS == "windows" {
		return syscall.Errno(10061) // WSAECONNREFUSED
	}
	return syscall.ECONNREFUSED
}

func set(ps ...uint16) map[uint16]bool {
	m := map[uint16]bool{}
	for _, p := range ps {
		m[p] = true
	}
	return m
}

func metric(c result.Check, id string) float64 {
	for _, m := range c.Metrics {
		if m.ID == id && m.Value != nil {
			return *m.Value
		}
	}
	return -1
}

func portsIn(c result.Check, key string) [][2]int {
	for _, group := range [][]result.Message{c.Inferences, c.NotProven} {
		for _, m := range group {
			if m.Key == key {
				return m.Params["ports"].([][2]int)
			}
		}
	}
	return nil
}

func TestRun(t *testing.T) {
	baseline := runtime.NumGoroutine()
	n := startNode(t, true)
	p := path{
		drop: set(25), reset: set(445), intercept: set(80), rewrite: map[uint16]uint16{8080: 8081},
		dropOut: set(1900), dropBack: set(123),
	}
	var scans []progress.Event
	ctx := progress.With(t.Context(), func(e progress.Event) { scans = append(scans, e) })
	checks, err := Run(ctx, n.config(p, "1-200,445,1900,8080"), n.inv, "vtest", []string{TCPID, UDPID})
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 2 || checks[0].ID != TCPID || checks[1].ID != UDPID {
		t.Fatalf("checks %v", checks)
	}
	tcp, udp := checks[0], checks[1]
	if !slices.ContainsFunc(scans, func(e progress.Event) bool { return e.Check == UDPID }) {
		t.Fatal("no progress during the UDP scan")
	}
	for _, e := range scans {
		if e.Kind != progress.Scan || e.Family != "ipv4" || (e.Check != TCPID && e.Check != UDPID) ||
			e.Pass < 1 || e.Total < 1 || e.Done < 0 || e.Done > e.Total || e.Reached > 202 {
			t.Errorf("scan progress: %+v", e)
		}
	}
	for _, c := range checks {
		if c.Status != result.Warn || metric(c, "tested") != 202 || metric(c, "excluded") != 1 {
			t.Fatalf("%s: %s, tested %v, excluded %v; %v", c.ID, c.Status, metric(c, "tested"), metric(c, "excluded"), messageKeys(c))
		}
	}
	for key, want := range map[string][][2]int{
		"tcp_ports.inference.no_answer":   {{25, 25}},
		"tcp_ports.inference.refused":     {{445, 445}},
		"tcp_ports.inference.intercepted": {{80, 80}},
		"tcp_ports.inference.rewritten":   {{8080, 8080}},
		"ports.not_proven.excluded":       {{22, 22}},
	} {
		if got := portsIn(tcp, key); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", key, got, want)
		}
	}
	for key, want := range map[string][][2]int{
		"udp_ports.inference.lost_outbound": {{1900, 1900}},
		"udp_ports.inference.lost_return":   {{123, 123}},
	} {
		if got := portsIn(udp, key); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", key, got, want)
		}
	}
	if metric(udp, "open") != 200 || metric(tcp, "open") != 198 {
		t.Errorf("open: tcp %v, udp %v", metric(tcp, "open"), metric(udp, "open"))
	}
	if tcp.Node == nil || tcp.Node.Granted.PortRate != 3002 || tcp.Params["control_port"] != 7445 {
		t.Errorf("node report %+v params %v", tcp.Node, tcp.Params)
	}
	waitForGoroutines(t, baseline)
}

func TestRunWithoutPortChecks(t *testing.T) {
	n := startNode(t, false)
	checks, _ := Run(context.Background(), n.config(path{}, "1-10"), n.inv, "vtest", []string{TCPID, UDPID})
	for _, c := range checks {
		if c.Status != result.Unsupported || !slices.Contains(messageKeys(c), "ports.unsupported.node") {
			t.Fatalf("%s: %s %v", c.ID, c.Status, messageKeys(c))
		}
	}
}

// Rule 0c: a control port that never answers makes every result untellable.
func TestRunControlPortSilent(t *testing.T) {
	n := startNode(t, true)
	checks, _ := Run(context.Background(), n.config(path{drop: set(7445)}, "1-10"), n.inv, "vtest", []string{TCPID})
	if c := checks[0]; c.Status != result.Error || c.Error == nil || c.Error.Key != "ports.error.control" {
		t.Fatalf("%s %v", c.Status, c.Error)
	}
}

func TestRunInterrupted(t *testing.T) {
	n := startNode(t, true)
	cfg := n.config(path{}, "")
	cfg.rate = 500
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var scan progress.Event
	ctx = progress.With(ctx, func(e progress.Event) {
		scan = e
		cancel()
	})
	start := time.Now()
	checks, _ := Run(ctx, cfg, n.inv, "vtest", []string{TCPID})
	if d := time.Since(start); d > 15*time.Second {
		t.Fatalf("an interrupted scan took %v to stop", d)
	}
	c := checks[0]
	if scan.Kind != progress.Scan || scan.Check != TCPID || scan.Family != c.Path.Family || scan.Pass != 1 {
		t.Fatalf("progress before cancellation: %+v", scan)
	}
	if !slices.Contains(messageKeys(c), "ports.warning.interrupted") || metric(c, "untested") < 60000 {
		t.Fatalf("%s %v untested %v", c.Status, messageKeys(c), metric(c, "untested"))
	}
}

func waitForGoroutines(t *testing.T, baseline int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for runtime.NumGoroutine() > baseline+8 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > baseline+8 {
		t.Fatalf("goroutines %d, baseline %d", n, baseline)
	}
}
