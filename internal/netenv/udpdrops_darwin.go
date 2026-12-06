package netenv

import (
	"encoding/binary"

	"golang.org/x/sys/unix"
)

// udpsFullsock is where struct udpstat (netinet/udp_var.h) keeps udps_fullsock,
// the datagrams dropped for a full socket buffer: its seventh 32-bit counter.
const udpsFullsock = 6 * 4

func udpDrops() (uint64, bool) {
	b, err := unix.SysctlRaw("net.inet.udp.stats")
	if err != nil || len(b) < udpsFullsock+4 {
		return 0, false
	}
	return uint64(binary.NativeEndian.Uint32(b[udpsFullsock:])), true
}
