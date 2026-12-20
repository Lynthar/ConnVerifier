package netx

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func connectionInfo(c net.Conn) (*unix.TCPConnectionInfo, bool) {
	sc, isSys := c.(syscall.Conn)
	if !isSys {
		return nil, false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return nil, false
	}
	var info *unix.TCPConnectionInfo
	var serr error
	if err := raw.Control(func(fd uintptr) {
		info, serr = unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
	}); err != nil || serr != nil {
		return nil, false
	}
	return info, true
}

// tcpSent counts segments as bytes ÷ MSS (txbytes holds what was sent again):
// txpackets counts a send the interface splits (TSO) as one, the packets sent
// again nearly one a segment, so their ratio would overstate loss severalfold.
func tcpSent(c net.Conn) (sent, resent uint64, ok bool) {
	info, ok := connectionInfo(c)
	if !ok || info.Maxseg == 0 {
		return 0, 0, false
	}
	mss := uint64(info.Maxseg)
	return (info.Txbytes + mss - 1) / mss, (info.Txretransmitbytes + mss - 1) / mss, true
}

// tcpCounts takes txbytes as it is: it already holds what was sent again. Whether
// txpackets does is not established, so the packets sent again are added to it:
// counting them twice only overstates.
func tcpCounts(c net.Conn) (TCPCount, bool) {
	info, ok := connectionInfo(c)
	if !ok {
		return TCPCount{}, false
	}
	return TCPCount{
		SentBytes:     info.Txbytes,
		ReceivedBytes: info.Rxbytes,
		SentData:      info.Txpackets + info.Txretransmitpackets,
		ReceivedData:  info.Rxpackets,
		MSS:           int(info.Maxseg),
	}, true
}
