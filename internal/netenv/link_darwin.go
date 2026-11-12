package netenv

import (
	"bytes"
	"encoding/binary"
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

// struct ifmibdata (net/if_mib.h): a 16-byte name, nine 32-bit words, then if_data64.
// The routing socket's if_msghdr2 carries if_data64 too, but its byte counters come
// back cut to 32 bits, which wrap after 4 GiB.
const (
	ifmibIfdata   = 2 // IFMIB_IFDATA
	ifdataGeneral = 1 // IFDATA_GENERAL
	ifmdData      = 16 + 9*4
)

var (
	ibytesAt = ifmdData + int(unsafe.Offsetof(unix.IfData64{}.Ibytes))
	obytesAt = ifmdData + int(unsafe.Offsetof(unix.IfData64{}.Obytes))
)

func link(name string) (LinkCounts, bool) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return LinkCounts{}, false
	}
	b, err := unix.SysctlRaw("net", unix.AF_LINK, 0, ifmibIfdata, ifi.Index, ifdataGeneral)
	if err != nil {
		return LinkCounts{}, false
	}
	return ifmib(b, name)
}

// ifmib reads the byte counters of an ifmibdata that names interface name.
func ifmib(b []byte, name string) (LinkCounts, bool) {
	if len(b) < obytesAt+8 || string(bytes.TrimRight(b[:16], "\x00")) != name {
		return LinkCounts{}, false
	}
	return LinkCounts{Received: binary.NativeEndian.Uint64(b[ibytesAt:]), Sent: binary.NativeEndian.Uint64(b[obytesAt:])}, true
}
