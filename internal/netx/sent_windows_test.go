package netx

import (
	"context"
	"io"
	"net"
	"testing"
)

func TestTCPCountsWindows(t *testing.T) {
	ln, err := Listen(context.Background(), "127.0.0.1:0", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const n = 1 << 20
	got := make(chan TCPCount, 1)
	go func() {
		s, err := ln.Accept()
		if err != nil {
			close(got)
			return
		}
		defer s.Close()
		io.CopyN(io.Discard, s, n)
		c, _ := TCPCounts(s)
		got <- c
	}()
	c, err := Dialer(0, 0).Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(make([]byte, n)); err != nil {
		t.Fatal(err)
	}
	recv := <-got
	sent, ok := TCPCounts(c)
	if !ok || sent.SentBytes < n || sent.MSS <= 0 || sent.SentData != 0 || sent.CtrlKnown {
		t.Fatalf("sender's counts after a 1 MiB write = %+v, %v; want bytes and MSS, no segments", sent, ok)
	}
	if recv.ReceivedBytes != n {
		t.Fatalf("receiver's counts after reading 1 MiB = %+v", recv)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, ok := TCPCounts(a); ok {
		t.Fatal("a pipe has no TCP counters")
	}
}
