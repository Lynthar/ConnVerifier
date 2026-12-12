package nat

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const (
	mappingSockets = 2
	filterListen   = 3 * time.Second // the node's probes take 0.6 s; the rest is the path
)

// seen is what one mapping socket learned: its own address, and the source the
// node saw at each of its sockets (by Via), zero where none answered.
type seen struct {
	local netip.AddrPort
	at    [3]netip.AddrPort
}

// mapping sends a request from each of two fresh sockets to every node socket the
// session has, the STAMP port first.
func (p *path) mapping(ctx context.Context) ([]seen, error) {
	targets := [3]netip.AddrPort{p.main, p.port, p.alt}
	var out []seen
	for range mappingSockets {
		c, err := p.listen(ctx)
		if err != nil {
			return out, err
		}
		s := seen{local: udpAddr(c.LocalAddr())}
		for via, to := range targets {
			if to.IsValid() {
				s.at[via] = p.ask(ctx, c, to, byte(via))
			}
		}
		c.Close()
		out = append(out, s)
	}
	return out, nil
}

// ask sends a mapping request to one node socket, up to three times, and returns
// the source the node saw, or zero.
func (p *path) ask(ctx context.Context, c *net.UDPConn, to netip.AddrPort, via byte) netip.AddrPort {
	req := protocol.NAT{Kind: protocol.NATMapRequest, SSID: p.ssid, Seq: p.next()}
	for range probeTries {
		if _, err := c.WriteToUDPAddrPort(req.Marshal(p.key), to); err != nil {
			return netip.AddrPort{}
		}
		var got netip.AddrPort
		p.read(ctx, c, time.Now().Add(replyWait), func(r protocol.NAT) bool {
			if r.Kind == protocol.NATMapReply && r.Seq == req.Seq && r.Via == via {
				got = r.Addr
				return true
			}
			return false
		})
		if got.IsValid() || ctx.Err() != nil {
			return got
		}
	}
	return netip.AddrPort{}
}

// read hands every verified datagram on c to take until it returns true, the
// deadline passes or ctx ends.
func (p *path) read(ctx context.Context, c *net.UDPConn, deadline time.Time, take func(protocol.NAT) bool) {
	c.SetReadDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { c.SetReadDeadline(time.Now()) })
	defer stop()
	buf := make([]byte, protocol.NATMaxSize+1)
	for {
		n, err := c.Read(buf)
		if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue // an ICMP error on an unconnected socket says nothing here
		}
		if r, err := protocol.ParseNAT(buf[:n], p.key); err == nil && take(r) {
			return
		}
	}
}

// filtering has the node probe a mapping that has sent only to its STAMP port,
// from each node socket, and counts what arrived by socket. The socket sends
// nowhere else: a datagram to another node socket would open that way in.
func (p *path) filtering(ctx context.Context) (got [3]int, err error) {
	c, err := p.listen(ctx)
	if err != nil {
		return got, err
	}
	defer c.Close()
	for attempt := range 2 {
		if attempt > 0 && (got[protocol.NATViaMain] > 0 || p.grant.Filters < 2) {
			break
		}
		req := protocol.NAT{Kind: protocol.NATFilterRequest, SSID: p.ssid, Seq: p.next()}
		if _, err := c.WriteToUDPAddrPort(req.Marshal(p.key), p.main); err != nil {
			return got, err
		}
		p.read(ctx, c, time.Now().Add(filterListen), func(r protocol.NAT) bool {
			if r.Kind == protocol.NATFilterProbe && r.Seq == req.Seq && int(r.Via) < len(got) {
				got[r.Via]++
			}
			return false
		})
	}
	return got, nil
}

func measureNAT(ctx context.Context, c *result.Check, p *path, sess *nodeclient.Session) {
	seens, err := p.mapping(ctx)
	if err != nil {
		failed(c, "nat.error.socket", err)
		return
	}
	filter, err := p.filtering(ctx)
	if err != nil {
		failed(c, "nat.error.socket", err)
		return
	}
	var tcp *bool
	if obs, err := netip.ParseAddrPort(sess.Resp.ObservedAddr); err == nil && sess.Local.IsValid() {
		same := obs.Port() == sess.Local.Port()
		tcp = &same
	}
	finishNAT(c, p, seens, filter, tcp)
}

func udpAddr(a net.Addr) netip.AddrPort {
	if u, ok := a.(*net.UDPAddr); ok {
		ap := u.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return netip.AddrPort{}
}
