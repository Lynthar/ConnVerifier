package traffic

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/netx"
)

func TestTCPWire(t *testing.T) {
	v4 := NewTally("ipv4")
	// Linux counts every segment: 1000 full ones out, 10 with payload and 500 ACKs in.
	got := v4.tcpWire(netx.TCPCount{SentBytes: 1448 * 1000, SentData: 1000, SentCtrl: 2, ReceivedBytes: 900, ReceivedData: 10, ReceivedCtrl: 500, CtrlKnown: true, MSS: 1448})
	want := Bytes{Sent: 1448*1000 + 1000*66 + 2*94, Received: 900 + 10*66 + 500*94}
	if got != want {
		t.Errorf("Linux counts: %+v, want %+v", got, want)
	}
	// macOS counts segments with payload only, and fewer than the payload needs (LRO):
	// at least payload ÷ MSS each way, and an acknowledgement for each received.
	v6 := NewTally("ipv6")
	got = v6.tcpWire(netx.TCPCount{SentBytes: 300, SentData: 2, ReceivedBytes: 1428 * 100, ReceivedData: 20, MSS: 1428})
	want = Bytes{Received: 1428*100 + 100*86 + (2+noPayload)*114, Sent: 300 + 2*86 + (100+noPayload)*114}
	if got != want {
		t.Errorf("macOS counts: %+v, want %+v", got, want)
	}
	if v6.mss != 1428 {
		t.Errorf("largest MSS = %d, want 1428", v6.mss)
	}
}

// fakeTCP serves counts per connection; a missing one fails to read.
type fakeTCP map[net.Conn]netx.TCPCount

func (f fakeTCP) read(c net.Conn) (netx.TCPCount, bool) { n, ok := f[c]; return n, ok }

func TestTally(t *testing.T) {
	counts := fakeTCP{}
	tl := NewTally("ipv4")
	tl.tcp = counts.read
	var raws []net.Conn
	dial := tl.Dial(func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			buf := make([]byte, 64)
			for {
				if _, err := b.Read(buf); err != nil {
					return
				}
			}
		}()
		raws = append(raws, a)
		return a, nil
	})
	c1, _ := dial(context.Background(), "tcp", "192.0.2.1:443")
	c2, _ := dial(context.Background(), "tcp", "192.0.2.1:443")
	counts[raws[0]] = netx.TCPCount{SentBytes: 1000, SentData: 1, ReceivedBytes: 0, CtrlKnown: true, MSS: 1460}
	counts[raws[1]] = netx.TCPCount{ReceivedBytes: 2000, ReceivedData: 2, CtrlKnown: true, MSS: 1460}
	u := tl.UDP(c1) // any connected socket: one Read or Write is one datagram
	if _, err := u.Write(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}

	got, ok := tl.Snapshot()
	want := Bytes{Sent: 1000 + 66 + 100 + 42, Received: 2000 + 2*66}
	if !ok || got != want {
		t.Fatalf("Snapshot = %+v, %v; want %+v", got, ok, want)
	}
	// Closing reads the last counts; later changes to them no longer count.
	counts[raws[1]] = netx.TCPCount{ReceivedBytes: 3000, ReceivedData: 3, CtrlKnown: true, MSS: 1460}
	c2.Close()
	counts[raws[1]] = netx.TCPCount{ReceivedBytes: 9000, ReceivedData: 9, CtrlKnown: true, MSS: 1460}
	c2.Close()
	if got, _ := tl.Snapshot(); got.Received != 3000+3*66 {
		t.Fatalf("after close, received = %d, want %d", got.Received, 3000+3*66)
	}
	if r := tl.Resent(10, false); r != 10*(1460+66) {
		t.Fatalf("Resent(10, TCP) = %d", r)
	}
	if r := tl.Resent(10, true); r != 10*(1452+42) {
		t.Fatalf("Resent(10, QUIC) = %d", r)
	}
	if _, ok := c1.(syscall.Conn); !ok {
		t.Fatal("a counted connection does not reach its socket")
	}
	if _, err := c1.(syscall.Conn).SyscallConn(); err == nil {
		t.Fatal("a pipe answered for a socket")
	}

	// A counter that cannot be read spoils this and every later Snapshot.
	delete(counts, raws[0])
	if _, ok := tl.Snapshot(); ok {
		t.Fatal("Snapshot ok with a connection unread")
	}
	counts[raws[0]] = netx.TCPCount{CtrlKnown: true}
	if _, ok := tl.Snapshot(); ok {
		t.Fatal("Snapshot ok again after a failed read")
	}
	c1.Close()
}

func TestQUICWire(t *testing.T) {
	// A family not known, as for a host name, is counted with IPv6's header.
	for _, family := range []string{"ipv6", ""} {
		got := NewTally(family).quicWire(quic.ConnectionStats{BytesSent: 1000, PacketsSent: 2, BytesReceived: 5000, PacketsReceived: 4})
		if want := (Bytes{Sent: 1000 + 2*62, Received: 5000 + 4*62}); got != want {
			t.Errorf("family %q: quicWire = %+v, want %+v", family, got, want)
		}
	}
}

func TestWindow(t *testing.T) {
	t0 := time.Unix(1000, 0)
	at := func(s float64, lrx, ltx, orx, otx uint64) Sample {
		return Sample{At: t0.Add(time.Duration(s * float64(time.Second))), Link: netenv.LinkCounts{Received: lrx, Sent: ltx}, Own: Bytes{Received: orx, Sent: otx}, OK: true}
	}
	a, b := at(0, 100, 100, 10, 10), at(2, 1100, 400, 810, 360)
	other, own, secs, ok := Window(a, b, 50)
	if !ok || secs != 2 || own != (Bytes{Received: 850, Sent: 350}) || other != (Bytes{Received: 150, Sent: 0}) {
		t.Fatalf("Window = %+v, %+v, %v, %v", other, own, secs, ok)
	}
	for name, w := range map[string][2]Sample{
		"unknown start":   {{At: t0}, b},
		"link backwards":  {a, at(2, 50, 400, 810, 360)},
		"own backwards":   {a, at(2, 1100, 400, 5, 360)},
		"no time between": {a, at(0, 1100, 400, 810, 360)},
		"unknown end":     {a, {At: b.At}},
	} {
		if _, _, _, ok := Window(w[0], w[1], 0); ok {
			t.Errorf("%s: Window ok", name)
		}
	}
	if s := Take(nil, NewTally("ipv4")); s.OK {
		t.Fatal("a Sample without a link reads as known")
	}
}
