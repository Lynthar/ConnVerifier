//go:build !windows

package gateway

import (
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/Lynthar/ConnVerifier/internal/clock"
	"github.com/Lynthar/ConnVerifier/internal/netx"
)

// icmpProber sends echo requests on one socket; a reader goroutine hands each
// reply to the probe waiting for its sequence number.
type icmpProber struct {
	conn      *icmp.PacketConn
	gw        netip.Addr
	dst       net.Addr
	proto     int
	req, resp icmp.Type
	id        int
	raw       bool // a raw socket: replies to other programs' echoes arrive too

	mu      sync.Mutex
	waiting map[int]chan time.Time
	done    chan struct{}
}

func newICMP(gw netip.Addr) (prober, error) {
	family, proto, req, resp := "ipv4", 1, icmp.Type(ipv4.ICMPTypeEcho), icmp.Type(ipv4.ICMPTypeEchoReply)
	if !gw.Unmap().Is4() {
		family, proto, req, resp = "ipv6", 58, ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
	}
	conn, raw, err := netx.ListenICMP(family)
	if err != nil {
		return nil, err
	}
	p := &icmpProber{
		conn: conn, gw: gw.Unmap().WithZone(""), proto: proto, req: req, resp: resp, id: rand.IntN(1 << 16), raw: raw,
		dst:     &net.UDPAddr{IP: gw.Unmap().AsSlice(), Zone: gw.Zone()},
		waiting: map[int]chan time.Time{}, done: make(chan struct{}),
	}
	if raw {
		p.dst = &net.IPAddr{IP: gw.Unmap().AsSlice(), Zone: gw.Zone()}
	}
	go p.read()
	return p, nil
}

func (p *icmpProber) read() {
	defer close(p.done)
	b := make([]byte, 1500)
	for {
		n, from, err := p.conn.ReadFrom(b)
		at := clock.Now()
		if err != nil {
			return
		}
		m, err := icmp.ParseMessage(p.proto, b[:n])
		if err != nil || m.Type != p.resp {
			continue
		}
		echo, ok := m.Body.(*icmp.Echo)
		if !ok || !p.from(from) || ((p.raw || runtime.GOOS != "linux") && echo.ID != p.id) {
			continue // Linux's unprivileged socket puts its own ID in and lets only its replies through
		}
		p.mu.Lock()
		ch := p.waiting[echo.Seq]
		delete(p.waiting, echo.Seq)
		p.mu.Unlock()
		if ch != nil {
			ch <- at
		}
	}
}

func (p *icmpProber) from(a net.Addr) bool {
	var b []byte
	switch a := a.(type) {
	case *net.UDPAddr:
		b = a.IP
	case *net.IPAddr:
		b = a.IP
	}
	ip, ok := netip.AddrFromSlice(b)
	return ok && ip.Unmap() == p.gw
}

func (p *icmpProber) probe(ctx context.Context, seq int) reply {
	seq &= 0xffff
	ch := make(chan time.Time, 1)
	p.mu.Lock()
	p.waiting[seq] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.waiting, seq)
		p.mu.Unlock()
	}()
	b, err := (&icmp.Message{Type: p.req, Body: &icmp.Echo{ID: p.id, Seq: seq, Data: make([]byte, echoBytes)}}).Marshal(nil)
	if err != nil {
		return reply{}
	}
	sent := clock.Now()
	if _, err := p.conn.WriteTo(b, p.dst); err != nil {
		return reply{} // not sent is lost: the host could not reach its gateway
	}
	wait := time.NewTimer(replyWait)
	defer wait.Stop()
	select {
	case at := <-ch:
		return reply{rtt: at.Sub(sent), ok: true}
	case <-wait.C:
		return reply{}
	case <-ctx.Done():
		return reply{cut: true}
	}
}

func (p *icmpProber) close() {
	p.conn.Close()
	<-p.done
}
