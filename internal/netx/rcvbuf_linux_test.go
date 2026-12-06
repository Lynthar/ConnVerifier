package netx

import (
	"context"
	"net"
	"os"
	"testing"
)

func TestSetReadBufferPastTheCap(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("taking a buffer past net.core.rmem_max needs CAP_NET_ADMIN")
	}
	pc, err := ListenPacket(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	const n = 64 << 20 // past any default rmem_max
	SetReadBuffer(pc.(*net.UDPConn), n)
	if got, _, ok := UDPBuffers(pc); !ok || got/2 < n {
		t.Errorf("receive buffer %d (ok %v), asked for %d", got, ok, n)
	}
}
