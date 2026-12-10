package capacity

import (
	"net/netip"
	"sync"
)

// The IANA dynamic range orders the ports when the host does not report its own.
const (
	dynamicFirst = 49152
	dynamicLast  = 65535
	firstPort    = 1024
)

// portPool hands out each source port of each address once per run: a port that
// failed may still hold a router's table entry, so it is not tried again. Ports
// outside the host's ephemeral range come first, leaving that range to other programs.
type portPool struct {
	mu    sync.Mutex
	addrs []netip.Addr
	order []uint16
	next  []int // per address, the index into order of its next port
	turn  int
}

func newPortPool(addrs []netip.Addr, first, last int, known bool) *portPool {
	if !known {
		first, last = dynamicFirst, dynamicLast
	}
	order := make([]uint16, 0, dynamicLast-firstPort+1)
	for p := firstPort; p <= dynamicLast; p++ {
		if p < first || p > last {
			order = append(order, uint16(p))
		}
	}
	for p := max(first, firstPort); p <= min(last, dynamicLast); p++ {
		order = append(order, uint16(p))
	}
	return &portPool{addrs: addrs, order: order, next: make([]int, len(addrs))}
}

// take returns the next unused source, taking the addresses in turn, and false
// once every address has used every port.
func (p *portPool) take() (netip.AddrPort, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for range p.addrs {
		i := p.turn
		p.turn = (p.turn + 1) % len(p.addrs)
		if p.next[i] < len(p.order) {
			port := p.order[p.next[i]]
			p.next[i]++
			return netip.AddrPortFrom(p.addrs[i], port), true
		}
	}
	return netip.AddrPort{}, false
}
