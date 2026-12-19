package nat

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// direction is one way's search and what it saw of ICMP too-big: visible says
// whether such a message would have been seen at all.
type direction struct {
	s          search
	ok         bool
	visible    bool
	tooBig     int  // messages seen
	icmpMTU    int  // the least MTU they named, 0 when none named one
	fragmented int  // probes the node said arrived in fragments (up only)
	blind      bool // up: this host sends without DF and the node cannot tell fragments
}

// sizer probes one direction over a socket connected to the node's STAMP port.
type sizer struct {
	c         *net.UDPConn
	p         *path
	wait      time.Duration
	downs     int // NATSizeDown the node will still send
	icmp      *direction
	nodeTells bool // the last size acknowledgement could say whether the probe was split
}

var errBudget = errors.New("the node's probe budget is spent")

// minWait is the shortest an answer is waited for, whatever the round trip.
const minWait = 300 * time.Millisecond

// up sends a size probe and waits for its acknowledgement of the same size. A
// probe the node says arrived in fragments did not fit; nodeTells records whether
// the node could say.
func (z *sizer) up(ctx context.Context, size int) (bool, error) {
	req := protocol.NAT{Kind: protocol.NATSizeProbe, SSID: z.p.ssid, Seq: z.p.next(), Size: uint16(size - z.p.ipOverhead())}
	ack, ok, err := z.exchange(ctx, req, protocol.NATSizeAck, req.Size)
	if !ok {
		return false, err
	}
	z.nodeTells = ack.MTU != protocol.NATMTUUnknown
	if z.nodeTells && ack.MTU != protocol.NATMTUNone {
		z.icmp.fragmented++
		return false, nil
	}
	return true, nil
}

// down asks the node for a datagram of size and waits for it.
func (z *sizer) down(ctx context.Context, size int) (bool, error) {
	if z.downs <= 1 { // the last one reads the node's view of ICMP
		return false, errBudget
	}
	z.downs--
	req := protocol.NAT{Kind: protocol.NATSizeRequest, SSID: z.p.ssid, Seq: z.p.next(), Size: uint16(size - z.p.ipOverhead())}
	_, ok, err := z.exchange(ctx, req, protocol.NATSizeDown, req.Size)
	return ok, err
}

// exchange sends req and reads until the answer of kind and size to its sequence
// or the wait passes. An EMSGSIZE on the socket is an ICMP too-big arriving
// (Linux); the exchange goes on.
func (z *sizer) exchange(ctx context.Context, req protocol.NAT, kind byte, size uint16) (protocol.NAT, bool, error) {
	if ctx.Err() != nil {
		return protocol.NAT{}, false, ctx.Err()
	}
	deadline := time.Now().Add(z.wait)
	z.c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { z.c.SetDeadline(time.Now()) })
	defer stop()
	b := req.Marshal(z.p.key)
	for range 2 {
		_, err := z.c.Write(b)
		if err == nil {
			break
		}
		if !z.tooBig(err) {
			return protocol.NAT{}, false, err
		}
	}
	buf := make([]byte, protocol.NATMaxSize+1)
	for {
		n, err := z.c.Read(buf)
		switch {
		case err == nil:
		case z.tooBig(err):
			continue
		case errors.Is(err, os.ErrDeadlineExceeded):
			return protocol.NAT{}, false, nil
		default:
			return protocol.NAT{}, false, err
		}
		p, perr := protocol.ParseNAT(buf[:n], z.p.key)
		if perr == nil && p.Kind == kind && p.Seq == req.Seq && p.Size == size {
			return p, true, nil
		}
	}
}

// tooBig reports whether err is an ICMP too-big the socket was told of, and
// counts it with the MTUs the system kept.
func (z *sizer) tooBig(err error) bool {
	if !errors.Is(err, syscall.EMSGSIZE) {
		return false
	}
	z.icmp.tooBig++
	for _, tb := range netx.TooBigs(z.c) {
		if z.icmp.icmpMTU == 0 || tb.MTU < z.icmp.icmpMTU {
			z.icmp.icmpMTU = tb.MTU
		}
	}
	return true
}

// measurePMTU searches each direction in turn over one socket. The top is this
// host's interface MTU when lower than 1500: nothing larger leaves or arrives.
func measurePMTU(ctx context.Context, c *result.Check, p *path) {
	conn, err := netx.DialUDPFrom(ctx, netip.AddrPortFrom(p.local, 0), p.main.String())
	if err != nil {
		failed(c, "pmtu.error.socket", err)
		return
	}
	defer conn.Close()
	if _, err := netx.ProbeMTU(conn); err != nil {
		failed(c, "pmtu.error.socket", err)
		return
	}
	top, ifMTU := sizeTop, interfaceMTU(ctx, p.main.String())
	if ifMTU > 0 {
		top = min(top, ifMTU)
	}
	small := p.ipOverhead() + protocol.NATHeaderLen
	var up, down direction
	up.visible = netx.TooBigVisible(p.family)
	z := &sizer{c: conn, p: p, wait: replyWait, downs: p.grant.Downs, icmp: &up}
	sent := time.Now()
	answered, _ := z.up(ctx, small)
	if answered {
		z.wait = min(replyWait, max(minWait, 4*time.Since(sent)))
	}
	// Without DF, a probe split on the way arrives whole and would read as fitting.
	if up.blind = answered && !z.nodeTells && !p.sendsDF; !up.blind {
		up.s, up.ok = findPMTU(ctx, z.up, small, top)
	}
	z.icmp = &down
	down.s, down.ok = findPMTU(ctx, z.down, small, top)
	down.visible, down.icmpMTU = nodeICMP(ctx, z, small)
	if down.icmpMTU > 0 {
		down.tooBig = 1
	}
	finishPMTU(c, p, up, down, ifMTU)
}

// nodeICMP reads what the node saw of ICMP too-big toward this host, with the
// one size request kept back for it.
func nodeICMP(ctx context.Context, z *sizer, small int) (visible bool, mtu int) {
	req := protocol.NAT{Kind: protocol.NATSizeRequest, SSID: z.p.ssid, Seq: z.p.next(), Size: uint16(small - z.p.ipOverhead())}
	for range probeTries {
		z.c.SetDeadline(time.Now().Add(z.wait))
		if _, err := z.c.Write(req.Marshal(z.p.key)); err != nil {
			return false, 0
		}
		buf := make([]byte, protocol.NATMaxSize+1)
		for {
			n, err := z.c.Read(buf)
			if err != nil {
				break
			}
			if p, perr := protocol.ParseNAT(buf[:n], z.p.key); perr == nil && p.Kind == protocol.NATSizeDown && p.Seq == req.Seq {
				switch p.MTU {
				case protocol.NATMTUUnknown:
					return false, 0
				case protocol.NATMTUNone:
					return true, 0
				}
				return true, int(p.MTU)
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	return false, 0
}

func interfaceMTU(ctx context.Context, to string) int {
	r, err := netenv.RouteTo(ctx, to)
	if err != nil || r.Interface == "" {
		return 0
	}
	ifc, err := net.InterfaceByName(r.Interface)
	if err != nil {
		return 0
	}
	return ifc.MTU
}
