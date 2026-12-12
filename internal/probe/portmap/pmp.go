package portmap

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netx"
)

// NAT-PMP and PCP share the gateway's port 5351 and tell themselves apart by the
// version in the first byte: 0 for NAT-PMP (RFC 6886), 2 for PCP (RFC 6887).
const (
	pmpVersion = 0
	pcpVersion = 2
	pmpReply   = 128 // opcode 0's answer, the outside address
	pcpReply   = 0x80
	pcpLen     = 24
)

// pmpWaits are how long each round of requests is waited on: RFC 6886's first
// two intervals, of the nine it goes through before calling a gateway silent. A
// router that answers at all answers within these.
var pmpWaits = []time.Duration{250 * time.Millisecond, 750 * time.Millisecond}

// askPMP sends NAT-PMP's outside-address request and PCP's ANNOUNCE, which only
// tells a client the server is there, over one socket connected to the gateway,
// so nothing else's answer is taken. A NAT-PMP answer with result 0 carries the
// outside address; PCP has no way to give it without a mapping (RFC 6887 §11.6).
func askPMP(ctx context.Context, gw netip.Addr, port uint16) (natpmp, pcp string, ext netip.Addr) {
	natpmp, pcp = silent, silent
	c, err := netx.DialUDP(ctx, netip.AddrPortFrom(gw, port).String())
	if err != nil {
		return
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.SetReadDeadline(time.Now()) })
	defer stop()
	local := netip.MustParseAddrPort(c.LocalAddr().String()).Addr()
	buf := make([]byte, 1100) // PCP's largest message
	for _, wait := range pmpWaits {
		if natpmp == silent {
			c.Write([]byte{pmpVersion, 0})
		}
		if pcp == silent {
			c.Write(announce(local))
		}
		c.SetReadDeadline(time.Now().Add(wait))
		for (natpmp == silent || pcp == silent) && ctx.Err() == nil {
			n, err := c.Read(buf)
			if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, net.ErrClosed) {
				break
			}
			if err != nil {
				continue // an ICMP port unreachable: nothing listens there
			}
			switch b := buf[:n]; {
			case n >= 12 && b[0] == pmpVersion && b[1] == pmpReply:
				natpmp = answered
				if a := netip.AddrFrom4([4]byte(b[8:12])); binary.BigEndian.Uint16(b[2:4]) == 0 && !a.IsUnspecified() {
					ext = a
				}
			case n >= 4 && b[0] == pmpVersion:
				natpmp = answered // a NAT-PMP server saying PCP's version is not its own
			case n >= pcpLen && b[0] == pcpVersion && b[1]&pcpReply != 0:
				pcp = answered
			}
		}
		if natpmp != silent && pcp != silent {
			break
		}
	}
	return
}

// announce is PCP's ANNOUNCE request: version, opcode 0, lifetime 0 and the
// client's address in IPv4-mapped form.
func announce(local netip.Addr) []byte {
	b := make([]byte, pcpLen)
	b[0] = pcpVersion
	addr := local.As16()
	copy(b[8:24], addr[:])
	return b
}
