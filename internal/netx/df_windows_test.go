package netx

import (
	"context"
	"net"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func mtuDiscover(t *testing.T, c syscall.Conn, level int) int {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var v int
	var gerr error
	raw.Control(func(fd uintptr) { v, gerr = windows.GetsockoptInt(windows.Handle(fd), level, ipMTUDiscover) })
	if gerr != nil {
		t.Fatal(gerr)
	}
	return v
}

func TestUDPv4IsNotFragmented(t *testing.T) {
	ctx := context.Background()
	pc, err := ListenPacket(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	c, err := DialUDP(ctx, pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, s := range []*net.UDPConn{pc.(*net.UDPConn), c} {
		if v := mtuDiscover(t, s, windows.IPPROTO_IP); v != pmtudDo {
			t.Fatalf("IP_MTU_DISCOVER = %d, want DO (%d)", v, pmtudDo)
		}
	}
}

// A socket that had IP_DONTFRAGMENT refused PROBE with WSAEINVAL, which made every
// path MTU check on Windows end in ERROR.
func TestProbeMTUSetsProbe(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		addr  string
		level int
	}{{"127.0.0.1:9", windows.IPPROTO_IP}, {"[::1]:9", windows.IPPROTO_IPV6}} {
		c, err := DialUDP(ctx, tc.addr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ProbeMTU(c); err != nil {
			t.Fatalf("%s: ProbeMTU: %v", tc.addr, err)
		}
		if v := mtuDiscover(t, c, tc.level); v != pmtudProbe {
			t.Errorf("%s: MTU_DISCOVER = %d, want PROBE (%d)", tc.addr, v, pmtudProbe)
		}
		c.Close()
	}
}
