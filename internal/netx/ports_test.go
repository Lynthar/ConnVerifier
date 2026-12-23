package netx

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestDialTCPFrom(t *testing.T) {
	ctx := t.Context()
	ln, err := Listen(ctx, "127.0.0.1:0", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	spare, err := Listen(ctx, "127.0.0.1:0", 0)
	if err != nil {
		t.Fatal(err)
	}
	local := spare.Addr().(*net.TCPAddr).AddrPort()
	spare.Close()

	const timeout = 5 * time.Second
	c, err := DialTCPFrom(ctx, local, ln.Addr().String(), timeout)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := c.LocalAddr().(*net.TCPAddr).AddrPort(); got != local {
		t.Fatalf("dialed from %v, want %v", got, local)
	}
	if second, err := DialTCPFrom(ctx, local, ln.Addr().String(), timeout); err == nil {
		second.Close()
		t.Fatal("a second connection bound the same port")
	} else if !IsPortTaken(err) {
		t.Errorf("second bind: %v", err)
	}
	// The first connection owns local throughout this dial, so nobody can listen there.
	if unexpected, err := DialTCPFrom(ctx, netip.AddrPort{}, local.String(), timeout); err == nil {
		unexpected.Close()
		t.Fatal("connected to a port without a listener")
	} else if IsPortTaken(err) || !IsRefused(err) {
		t.Errorf("dial to a port without a listener: %v", err)
	}
}

func TestDialUDPFromPortInUse(t *testing.T) {
	ctx := t.Context()
	pc, err := ListenPacket(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	remote := pc.LocalAddr().String()
	// Bound to the address: Windows lets another socket have a specific address of a port
	// that a socket left to the system holds on every address.
	c, err := DialUDPFrom(ctx, netip.MustParseAddrPort("127.0.0.1:0"), remote)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	local := c.LocalAddr().(*net.UDPAddr).AddrPort()
	if second, err := DialUDPFrom(ctx, local, remote); err == nil {
		second.Close()
		t.Fatal("a second UDP socket bound the same port")
	} else if !IsPortTaken(err) {
		t.Errorf("second bind: %v", err)
	}
}

func TestIsPortTaken(t *testing.T) {
	for _, errno := range []error{portTaken, portDenied} {
		for _, op := range []string{"bind", "connect"} {
			err := &net.OpError{Op: "dial", Err: os.NewSyscallError(op, errno)}
			if IsPortTaken(err) != (op == "bind" || errno == portTaken) {
				t.Errorf("IsPortTaken(%v) = %t", err, IsPortTaken(err))
			}
		}
	}
}
