package netx

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/Lynthar/ConnVerifier/internal/clock"
)

var (
	iphlpapi        = windows.NewLazySystemDLL("iphlpapi.dll")
	icmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	icmp6CreateFile = iphlpapi.NewProc("Icmp6CreateFile")
	icmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	icmpSendEcho2   = iphlpapi.NewProc("IcmpSendEcho2")
	icmp6SendEcho2  = iphlpapi.NewProc("Icmp6SendEcho2")
)

// Pinger sends ICMP echo requests through the Windows ICMP API, which needs no
// privilege; Windows has no unprivileged ICMP socket.
type Pinger struct{ v6 bool }

// NewPinger returns a Pinger for family "ipv4" or "ipv6", or why the API cannot
// be used.
func NewPinger(family string) (*Pinger, error) {
	p := &Pinger{v6: family == "ipv6"}
	h, err := p.open()
	if err != nil {
		return nil, err
	}
	icmpCloseHandle.Call(uintptr(h))
	return p, nil
}

func (p *Pinger) open() (windows.Handle, error) {
	create := icmpCreateFile
	if p.v6 {
		create = icmp6CreateFile
	}
	if err := create.Find(); err != nil {
		return 0, err
	}
	h, _, err := create.Call()
	if windows.Handle(h) == windows.InvalidHandle {
		return 0, err
	}
	return windows.Handle(h), nil
}

// Echo sends an echo request with size data bytes to dst and waits up to wait for
// its reply, timing the call. Each echo has a handle of its own, so echoes may
// overlap: a synchronous call on a shared handle could take another's completion.
func (p *Pinger) Echo(dst netip.Addr, size int, wait time.Duration) (rtt time.Duration, ok bool) {
	h, err := p.open()
	if err != nil {
		return 0, false
	}
	defer icmpCloseHandle.Call(uintptr(h))
	data := make([]byte, size)
	// Room for a reply, the data echoed, an ICMP error and an IO_STATUS_BLOCK.
	reply := make([]byte, 128+size)
	ms := uintptr(wait.Milliseconds())
	var n uintptr
	start := clock.Now()
	if p.v6 {
		src := windows.RawSockaddrInet6{Family: windows.AF_INET6}
		to := windows.RawSockaddrInet6{Family: windows.AF_INET6, Addr: dst.As16(), Scope_id: zoneIndex(dst.Zone())}
		n, _, _ = icmp6SendEcho2.Call(uintptr(h), 0, 0, 0, uintptr(unsafe.Pointer(&src)), uintptr(unsafe.Pointer(&to)),
			uintptr(unsafe.Pointer(unsafe.SliceData(data))), uintptr(size), 0,
			uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), ms)
	} else {
		a := dst.Unmap().As4()
		n, _, _ = icmpSendEcho2.Call(uintptr(h), 0, 0, 0, uintptr(binary.NativeEndian.Uint32(a[:])),
			uintptr(unsafe.Pointer(unsafe.SliceData(data))), uintptr(size), 0,
			uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), ms)
	}
	rtt = clock.Since(start)
	return rtt, n > 0 && echoReplied(reply, dst, p.v6)
}

// echoReplied reports whether the first reply in b is an echo reply from dst:
// ICMP_ECHO_REPLY starts with the address and the status; ICMPV6_ECHO_REPLY with a
// packed 26-byte address (the IPv6 address at 6), the status at 28.
func echoReplied(b []byte, dst netip.Addr, v6 bool) bool {
	const ipSuccess = 0
	if !v6 {
		a := dst.Unmap().As4()
		return [4]byte(b[0:4]) == a && binary.NativeEndian.Uint32(b[4:8]) == ipSuccess
	}
	return [16]byte(b[6:22]) == dst.As16() && binary.NativeEndian.Uint32(b[28:32]) == ipSuccess
}

// zoneIndex is the interface index a zone names, by number or by interface name.
func zoneIndex(zone string) uint32 {
	if zone == "" {
		return 0
	}
	if n, err := strconv.ParseUint(zone, 10, 32); err == nil {
		return uint32(n)
	}
	if ifi, err := net.InterfaceByName(zone); err == nil {
		return uint32(ifi.Index)
	}
	return 0
}
