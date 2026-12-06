package netx

import (
	"context"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// macOS refuses UDP datagrams over net.inet.udp.maxdgram (9216) before lo0's MTU
// (16384) could split one, so the option is read back instead of provoked.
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
		raw, err := s.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var v int
		var gerr error
		raw.Control(func(fd uintptr) { v, gerr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_DONTFRAG) })
		if gerr != nil || v != 1 {
			t.Fatalf("IP_DONTFRAG = %d, %v; want 1", v, gerr)
		}
	}
}
