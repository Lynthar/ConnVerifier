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
	typeAt   = ifmdData + int(unsafe.Offsetof(unix.IfData64{}.Type))
	ibytesAt = ifmdData + int(unsafe.Offsetof(unix.IfData64{}.Ibytes))
	obytesAt = ifmdData + int(unsafe.Offsetof(unix.IfData64{}.Obytes))
)

// iftBridge is IFT_BRIDGE. A bridge counts what it sends twice (vmnet's bridge100
// counted twice what its member and the VM behind it did), so its counters are not
// read: other traffic would be invented.
const iftBridge = 0xd1

func link(name string) (LinkCounts, bool) {
	b, ok := ifmibOf(name)
	if !ok {
		return LinkCounts{}, false
	}
	return ifmib(b, name)
}

func ifmibOf(name string) ([]byte, bool) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, false
	}
	b, err := unix.SysctlRaw("net", unix.AF_LINK, 0, ifmibIfdata, ifi.Index, ifdataGeneral)
	return b, err == nil
}

// isBridge reports whether interface name is a bridge.
func isBridge(name string) bool {
	b, ok := ifmibOf(name)
	return ok && bridge(b)
}

func bridge(b []byte) bool { return len(b) > typeAt && b[typeAt] == iftBridge }

// ifmib reads the byte counters of an ifmibdata that names interface name; a
// bridge's are not taken.
func ifmib(b []byte, name string) (LinkCounts, bool) {
	if len(b) < obytesAt+8 || string(bytes.TrimRight(b[:16], "\x00")) != name || bridge(b) {
		return LinkCounts{}, false
	}
	return LinkCounts{Received: binary.NativeEndian.Uint64(b[ibytesAt:]), Sent: binary.NativeEndian.Uint64(b[obytesAt:])}, true
}
