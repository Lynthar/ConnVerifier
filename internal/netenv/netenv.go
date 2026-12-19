// Package netenv reads facts about the host that bound what a check can measure.
// A fact the platform cannot provide is reported as unknown, never guessed.
package netenv

import (
	"os"
	"strings"
	"time"
)

// FlowLimit returns how many network flows (sockets) the system lets this process
// hold at once besides its open-file limit: macOS's NECP max_flows_per_client.
// Past it a new connect hangs or a datagram is dropped, with no error.
func FlowLimit() (limit uint64, ok bool) { return flowLimit() }

// FDLimit returns the process's current open-file limit. The Go runtime raises
// the soft limit to the hard limit at startup, so this is the effective value.
func FDLimit() (limit uint64, ok bool) {
	limit, ok = fdLimit()
	if limit >= 1<<62 {
		return 0, false // unlimited: no bound to report
	}
	return limit, ok
}

// EphemeralRange returns the inclusive range of ports the host assigns to outgoing connections.
func EphemeralRange() (first, last int, ok bool) {
	return ephemeralRange()
}

// ProcessCPU returns the CPU time this process has used, user and system together.
func ProcessCPU() (time.Duration, bool) { return processCPU() }

// TCPCongestion names the host's default TCP congestion control, or "" where it
// cannot be read (only Linux exposes it).
func TCPCongestion() string {
	b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
