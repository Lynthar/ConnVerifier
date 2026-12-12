package netx

import (
	"context"
	"net"
	"testing"
)

func TestSYNMSSOnLoopback(t *testing.T) {
	ln, err := Listen(context.Background(), "127.0.0.1:0", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if !SaveSYN(ln) {
		t.Skip("kernel keeps no SYN")
	}
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if mss, ok := SYNMSS(s); !ok || mss < 1000 {
		t.Fatalf("SYNMSS = %d, %v", mss, ok)
	}
	if _, ok := SYNMSS(s); ok {
		t.Fatal("the saved SYN was read twice")
	}
}

func TestProbeMTUKeepsICMP(t *testing.T) {
	pc, err := ListenPacket(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	keeps, err := ProbeMTU(pc.(*net.UDPConn))
	if err != nil || !keeps {
		t.Fatalf("ProbeMTU = %v, %v", keeps, err)
	}
	if got := TooBigs(pc.(*net.UDPConn)); len(got) != 0 {
		t.Fatalf("TooBigs on a fresh socket = %v", got)
	}
}
