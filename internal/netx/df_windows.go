package netx

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// Windows' PMTUD_STATE values for IP_MTU_DISCOVER and IPV6_MTU_DISCOVER; DONT and
// DO are the other way round from Linux.
const (
	ipMTUDiscover = 71
	pmtudDo       = 1 // DF set, refused above the path MTU the system learned
	pmtudProbe    = 3 // DF set, refused only above the interface MTU
)

// dontFragment sets DF on an IPv4 UDP socket: a datagram too large for the path is
// refused rather than split, so a speed test's packets are the sizes it counts.
// It must not use IP_DONTFRAGMENT: a socket that has it refuses IP_MTU_DISCOVER,
// which ProbeMTU needs.
func dontFragment(network, _ string, c syscall.RawConn) error {
	if network != "udp4" {
		return nil
	}
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipMTUDiscover, pmtudDo)
	}); err != nil {
		return err
	}
	return serr
}

func sendsDF(string) bool { return true }
