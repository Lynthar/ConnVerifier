package gateway

import (
	"context"
	"net/netip"

	"github.com/Lynthar/ConnVerifier/internal/netx"
)

// pingProber sends each probe through the Windows ICMP API, which matches replies
// to requests itself.
type pingProber struct {
	pinger *netx.Pinger
	gw     netip.Addr
}

func newICMP(gw netip.Addr) (prober, error) {
	family := "ipv4"
	if !gw.Unmap().Is4() {
		family = "ipv6"
	}
	p, err := netx.NewPinger(family)
	if err != nil {
		return nil, err
	}
	return pingProber{pinger: p, gw: gw}, nil
}

// probe returns once the call does, at most replyWait later, even when ctx ends
// first; a probe unanswered by then is cut, not lost.
func (p pingProber) probe(ctx context.Context, _ int) reply {
	rtt, ok := p.pinger.Echo(p.gw, echoBytes, replyWait)
	if !ok && ctx.Err() != nil {
		return reply{cut: true}
	}
	return reply{rtt: rtt, ok: ok}
}

func (pingProber) close() {}
