package traffic

import (
	"runtime"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
)

// HostWindow holds the host counters sampled during one load direction.
type HostWindow struct {
	Elapsed          time.Duration
	Ticks, Late      uint64
	CPU              float64
	CPUOK, TrafficOK bool
	Other, Own       Bytes
}

// Start begins sampling. Call the returned function once, when the transfer ends,
// before reading the window.
func (h *HostWindow) Start(period, slipLimit time.Duration, link Reader, own *Tally) func() {
	*h = HostWindow{}
	before := Take(link, own)
	cpu0, cpuOK := netenv.ProcessCPU()
	lag := netenv.StartLag(period, slipLimit)
	start := time.Now()
	return func() {
		h.Elapsed = time.Since(start)
		cpu1, ok := netenv.ProcessCPU()
		after := Take(link, own)
		h.Ticks, h.Late = lag.Stop()
		if cpuOK && ok && h.Elapsed > 0 {
			h.CPU, h.CPUOK = (cpu1-cpu0).Seconds()/(h.Elapsed.Seconds()*float64(runtime.GOMAXPROCS(0))), true
		}
		h.Other, h.Own, _, h.TrafficOK = Window(before, after, 0)
	}
}

// Lagging reports whether more than 5% of timer wake-ups exceeded the slip limit.
func (h HostWindow) Lagging() bool { return h.Late > h.Ticks/20 }

// Direction returns the test's own and other host bytes in the loaded direction.
func (h HostWindow) Direction(upload bool) (own, other uint64, known bool) {
	own, other = h.Own.Received, h.Other.Received
	if upload {
		own, other = h.Own.Sent, h.Other.Sent
	}
	return own, other, h.TrafficOK && own > 0
}
