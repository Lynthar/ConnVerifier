//go:build linux || darwin

package netx

import (
	"context"
	"io"
	"net"
	"runtime"
	"testing"
)

func TestTCPSent(t *testing.T) {
	ln, err := Listen(context.Background(), "127.0.0.1:0", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		s, err := ln.Accept()
		if err == nil {
			io.Copy(io.Discard, s)
			s.Close()
		}
	}()
	c, err := Dialer(0, 0).Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	counts, countsOK := TCPCounts(c)
	sent, resent, ok := TCPSent(c)
	if !ok || sent == 0 || resent > sent {
		t.Fatalf("TCPSent = %d, %d, %v after a 1 MiB write; want some segments sent", sent, resent, ok)
	}
	// Segments, not sends: a send offloaded to the interface carries many.
	if countsOK && counts.MSS > 0 && sent < counts.SentBytes/uint64(counts.MSS) {
		t.Fatalf("TCPSent = %d segments after %d bytes at MSS %d; want at least bytes ÷ MSS",
			sent, counts.SentBytes, counts.MSS)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, _, ok := TCPSent(a); ok {
		t.Fatal("a pipe has no TCP counters")
	}
}

func TestTCPCounts(t *testing.T) {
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
	if !ok || sent.SentBytes < n || sent.SentData == 0 || sent.MSS <= 0 {
		t.Fatalf("sender's counts after a 1 MiB write = %+v, %v", sent, ok)
	}
	if recv.ReceivedBytes != n || recv.ReceivedData == 0 {
		t.Fatalf("receiver's counts after reading 1 MiB = %+v", recv)
	}
	if sent.CtrlKnown != (runtime.GOOS == "linux") || sent.CtrlKnown && (sent.ReceivedCtrl == 0 || recv.SentCtrl == 0) {
		t.Fatalf("segments without payload: sender %+v, receiver %+v; Linux counts the receiver's ACKs", sent, recv)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, ok := TCPCounts(a); ok {
		t.Fatal("a pipe has no TCP counters")
	}
}
