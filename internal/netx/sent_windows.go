package netx

import (
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// sioTCPInfo is SIO_TCP_INFO (Windows 10 1703 and later): _WSAIORW(IOC_VENDOR, 39).
const sioTCPInfo = windows.IOC_INOUT | windows.IOC_VENDOR | 39

// tcpInfoV0 is TCP_INFO_v0. Its 64-bit fields fall on 8-byte offsets, so the
// layout is the same on every Windows target.
type tcpInfoV0 struct {
	State             uint32
	Mss               uint32
	ConnectionTimeMs  uint64
	TimestampsEnabled uint8
	RttUs             uint32
	MinRttUs          uint32
	BytesInFlight     uint32
	Cwnd              uint32
	SndWnd            uint32
	RcvWnd            uint32
	RcvBuf            uint32
	BytesOut          uint64
	BytesIn           uint64
	BytesReordered    uint32
	BytesRetrans      uint32
	FastRetrans       uint32
	DupAcksIn         uint32
	TimeoutEpisodes   uint32
	SynRetrans        uint8
}

func tcpInfo(c net.Conn) (*tcpInfoV0, bool) {
	sc, isSys := c.(syscall.Conn)
	if !isSys {
		return nil, false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return nil, false
	}
	var info tcpInfoV0
	var serr error
	if err := raw.Control(func(fd uintptr) {
		var version, n uint32
		serr = windows.WSAIoctl(windows.Handle(fd), sioTCPInfo, (*byte)(unsafe.Pointer(&version)), uint32(unsafe.Sizeof(version)),
			(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), &n, nil, 0)
	}); err != nil || serr != nil {
		return nil, false
	}
	return &info, true
}

// tcpSent is unknown: Windows counts bytes, not segments.
func tcpSent(net.Conn) (sent, resent uint64, ok bool) { return 0, 0, false }

// tcpCounts has no segment counts, so they are left to be derived from the bytes.
// Whether BytesOut holds what was sent again is not established, so BytesRetrans
// is added to it: counting it twice only overstates.
func tcpCounts(c net.Conn) (TCPCount, bool) {
	info, ok := tcpInfo(c)
	if !ok {
		return TCPCount{}, false
	}
	return TCPCount{
		SentBytes:     info.BytesOut + uint64(info.BytesRetrans),
		ReceivedBytes: info.BytesIn,
		MSS:           int(info.Mss),
	}, true
}
