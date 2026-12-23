package nat

import (
	"context"
	"flag"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/node"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// loopNode runs a node on loopback with a STAMP socket, a speed-test socket and,
// standing in for a second address, a third socket on another port: every
// platform has only the one loopback address.
func loopNode(t *testing.T, alt bool) protocol.Invite {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	listen := func() net.PacketConn {
		pc, err := netx.ListenPacket(ctx, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return pc
	}
	ln, err := netx.Listen(ctx, "127.0.0.1:0", 0)
	if err != nil {
		t.Fatal(err)
	}
	sk := node.Sockets{TCP: ln, STAMP: listen(), Speed: listen()}
	if alt {
		sk.Alt = []net.PacketConn{listen()}
	}
	dir := filepath.Join(t.TempDir(), "node")
	stampPort := netip.MustParseAddrPort(sk.STAMP.LocalAddr().String()).Port()
	inv, err := node.CreateInvite(dir, "loop", []string{ln.Addr().String()}, int(stampPort), node.DefaultInviteLimits)
	if err != nil {
		t.Fatal(err)
	}
	var cfg node.Config
	fs := flag.NewFlagSet("node", flag.ContinueOnError)
	cfg.RegisterFlags(fs)
	if err := fs.Parse([]string{"-state-dir", dir}); err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	go func() { node.ServeOn(ctx, sk, cfg, "vtest"); close(stopped) }()
	t.Cleanup(func() { cancel(); <-stopped })
	return inv
}

// sk is a UDP socket of this platform, to ask netx what it can do.
func sk(t *testing.T) *net.UDPConn {
	pc, err := netx.ListenPacket(t.Context(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc.(*net.UDPConn)
}

func metric(c result.Check, id string) (float64, bool) {
	for _, m := range c.Metrics {
		if m.ID == id && m.Value != nil {
			return *m.Value, true
		}
	}
	return 0, false
}

func TestRunOverLoopback(t *testing.T) {
	inv := loopNode(t, true)
	checks, err := Run(t.Context(), Config{PMTU: true, NAT: true, Inbound: true, DialTimeout: 5 * time.Second}, inv, "vtest")
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 3 || checks[0].ID != PMTUID || checks[1].ID != NATID || checks[2].ID != InboundID {
		t.Fatalf("checks = %+v", checks)
	}
	pm, nt, in := checks[0], checks[1], checks[2]

	if pm.Status != result.Pass {
		t.Fatalf("pmtu = %s %+v %+v", pm.Status, pm.Warnings, pm.NotProven)
	}
	ids := []string{"pmtu.up", "pmtu.down"}
	if !netx.SendsDF("ipv4") && !netx.KeepFragSizes(sk(t)) { // macOS: a split probe would read as fitting
		if _, ok := metric(pm, "pmtu.up"); ok || !hasKey(pm.NotProven, "pmtu.not_proven.no_df") {
			t.Errorf("pmtu.up reported without DF or a node that sees fragments: %+v", pm)
		}
		ids = ids[1:]
	}
	for _, id := range ids {
		if v, ok := metric(pm, id); !ok || v != sizeTop {
			t.Errorf("%s = %v, %v; loopback carries 1500 bytes", id, v, ok)
		}
	}

	if nt.Status != result.Pass {
		t.Fatalf("nat = %s %+v", nt.Status, nt.Warnings)
	}
	want := map[string]float64{
		"mapping.answered": 2, "mapping.translated": 0, "mapping.port_preserved": 100,
		"mapping.varies_by_port": 0, "mapping.varies_by_address": 0,
		"filter.control": 3, "filter.other_port": 3, "filter.other_address": 3, "tcp.port_preserved": 100,
	}
	for id, v := range want {
		if got, ok := metric(nt, id); !ok || got != v {
			t.Errorf("%s = %v, %v; want %v", id, got, ok, v)
		}
	}
	if !hasKey(nt.Inferences, "nat.inference.p2p.any") || !hasKey(nt.Inferences, "nat.inference.not_translated") {
		t.Errorf("nat inferences = %+v", nt.Inferences)
	}

	if in.Status != result.Pass || in.Params["node_tcp"] != protocol.CallbackConnected {
		t.Fatalf("inbound = %s %+v %+v, error %+v", in.Status, in.Params, in.Warnings, in.Error)
	}
	if v, _ := metric(in, "tcp.reached"); v != 1 {
		t.Errorf("tcp.reached = %v", v)
	}
	if v, _ := metric(in, "udp.reached"); v != protocol.NATCallbackDatagrams {
		t.Errorf("udp.reached = %v", v)
	}
}

func TestRunWithoutAlternate(t *testing.T) {
	inv := loopNode(t, false)
	checks, err := Run(t.Context(), Config{NAT: true, DialTimeout: 5 * time.Second}, inv, "vtest")
	if err != nil {
		t.Fatal(err)
	}
	nt := checks[0]
	if _, ok := metric(nt, "mapping.varies_by_address"); ok || !hasKey(nt.NotProven, "nat.not_proven.no_address") ||
		!hasKey(nt.Inferences, "nat.inference.p2p.unknown") {
		t.Fatalf("without an alternate address: %+v %+v", nt.Metrics, nt.NotProven)
	}
}

func TestRunInviteWithoutUDP(t *testing.T) {
	inv := loopNode(t, false)
	inv.UDPPort = 0
	checks, err := Run(t.Context(), Config{PMTU: true, NAT: true, DialTimeout: 5 * time.Second}, inv, "vtest")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range checks {
		if c.Status != result.Unsupported || !hasKey(c.Warnings, "nat.unsupported.invite_without_udp") {
			t.Fatalf("%s = %s %+v", c.ID, c.Status, c.Warnings)
		}
	}
}

func hasKey(ms []result.Message, key string) bool {
	for _, m := range ms {
		if m.Key == key {
			return true
		}
	}
	return false
}
