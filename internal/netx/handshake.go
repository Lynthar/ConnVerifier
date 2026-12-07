package netx

import (
	"context"
	"net"
	"net/http/httptrace"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/clock"
)

// TimedDial measures the successful TCP connect attempt, excluding resolution
// and attempts to other addresses. A dial without trace events is timed whole.
func TimedDial(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), network, addr string) (net.Conn, time.Duration, error) {
	start := clock.Now()
	var starts sync.Map
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectStart: func(_, address string) { starts.Store(address, clock.Now()) },
	})
	c, err := dial(ctx, network, addr)
	if err != nil {
		return nil, 0, err
	}
	if t, ok := starts.Load(c.RemoteAddr().String()); ok {
		start = t.(time.Time)
	}
	return c, clock.Since(start), nil
}
