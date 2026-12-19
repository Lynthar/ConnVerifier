package netx

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// dontFragment sets IP_DONTFRAG on an IPv4 UDP socket: a datagram larger than the
// interface MTU is refused rather than split here. macOS 26 (SIP on) still sends
// it without DF, so a hop with a smaller MTU may split it.
func dontFragment(network, _ string, c syscall.RawConn) error {
	if network != "udp4" {
		return nil
	}
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_DONTFRAG, 1)
	}); err != nil {
		return err
	}
	return serr
}

// sendsDF: macOS 26 sends IPv4 UDP without DF whatever IP_DONTFRAG says (SIP on).
func sendsDF(family string) bool { return family == "ipv6" }
