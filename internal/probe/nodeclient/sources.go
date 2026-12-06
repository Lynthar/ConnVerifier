package nodeclient

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
)

// Sources remembers the local address of the first connection to each address
// dialed. What a check sends beside its session leaves from the one the session
// was opened over: the node takes anything from another address for a stranger's.
type Sources struct {
	mu sync.Mutex
	m  map[string]netip.Addr
}

// Record wraps dial; a connection whose local address is not an IP address fails,
// as nothing else could leave from it.
func (s *Sources) Record(dial DialFunc) DialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		la, ok := c.LocalAddr().(*net.TCPAddr)
		if !ok {
			c.Close()
			return nil, fmt.Errorf("local address %v is not TCP", c.LocalAddr())
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.m == nil {
			s.m = map[string]netip.Addr{}
		}
		if _, seen := s.m[address]; !seen {
			s.m[address] = la.AddrPort().Addr().Unmap()
		}
		return c, nil
	}
}

// Of is the local address the first connection to address left from, or the zero
// value when none was recorded.
func (s *Sources) Of(address string) netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[address]
}
