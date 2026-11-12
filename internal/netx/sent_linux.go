package netx

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

func tcpInfo(c net.Conn) (*unix.TCPInfo, bool) {
	sc, isSys := c.(syscall.Conn)
	if !isSys {
		return nil, false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return nil, false
	}
	var info *unix.TCPInfo
	var serr error
	if err := raw.Control(func(fd uintptr) {
		info, serr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil || serr != nil {
		return nil, false
	}
	return info, true
}

func tcpSent(c net.Conn) (sent, resent uint64, ok bool) {
	info, ok := tcpInfo(c)
	if !ok {
		return 0, 0, false
	}
	return uint64(info.Data_segs_out), uint64(info.Total_retrans), true
}

func tcpCounts(c net.Conn) (TCPCount, bool) {
	if !byteCounters() {
		return TCPCount{}, false
	}
	info, ok := tcpInfo(c)
	if !ok {
		return TCPCount{}, false
	}
	return TCPCount{
		SentBytes:     info.Bytes_sent,
		ReceivedBytes: info.Bytes_received,
		SentData:      uint64(info.Data_segs_out),
		ReceivedData:  uint64(info.Data_segs_in),
		SentCtrl:      uint64(info.Segs_out - min(info.Data_segs_out, info.Segs_out)),
		ReceivedCtrl:  uint64(info.Segs_in - min(info.Data_segs_in, info.Segs_in)),
		CtrlKnown:     true,
		MSS:           int(max(info.Snd_mss, info.Rcv_mss)),
	}, true
}

// byteCounters reports whether the kernel fills tcpi_bytes_sent (Linux 4.19); an
// older one leaves it zero, which would read as nothing sent.
var byteCounters = sync.OnceValue(func() bool {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return false
	}
	return kernelAtLeast(unix.ByteSliceToString(u.Release[:]), 4, 19)
})

// kernelAtLeast reports whether a release such as "5.15.0-91-generic" is at least
// major.minor.
func kernelAtLeast(release string, major, minor int) bool {
	parts := strings.SplitN(release, ".", 3)
	if len(parts) < 2 {
		return false
	}
	maj, err1 := strconv.Atoi(parts[0])
	end := strings.IndexFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' })
	if end < 0 {
		end = len(parts[1])
	}
	mnr, err2 := strconv.Atoi(parts[1][:end])
	if err1 != nil || err2 != nil {
		return false
	}
	return maj > major || maj == major && mnr >= minor
}
