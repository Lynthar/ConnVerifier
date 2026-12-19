package netx

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// probeMTU sets both families' options: a dual-stack socket sends IPv4 under the
// IPPROTO_IP ones. It fails only when neither family took them.
func probeMTU(c syscall.Conn) (bool, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return false, err
	}
	var v4, v6 error
	if cerr := raw.Control(func(fd uintptr) {
		v4 = errors.Join(unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE),
			unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVERR, 1))
		v6 = errors.Join(unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE),
			unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVERR, 1))
	}); cerr != nil {
		return false, cerr
	}
	if v4 != nil && v6 != nil {
		return false, v4
	}
	return true, nil
}

const (
	eeOriginICMP  = 2
	eeOriginICMP6 = 3
	icmpUnreach   = 3 // with code 4, fragmentation needed
	icmp6TooBig   = 2
)

func tooBigs(c syscall.Conn) []TooBig {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	var out []TooBig
	buf, oob := make([]byte, 64), make([]byte, 512)
	raw.Control(func(fd uintptr) {
		for {
			_, oobn, _, from, err := unix.Recvmsg(int(fd), buf, oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
			if err != nil {
				return
			}
			msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
			if err != nil {
				continue
			}
			for _, m := range msgs {
				if mtu, ok := tooBigMTU(m); ok {
					out = append(out, TooBig{To: sockaddrAddrPort(from), MTU: mtu})
				}
			}
		}
	})
	return out
}

// tooBigMTU reads a sock_extended_err: errno, origin, type, code, pad, then info,
// which for EMSGSIZE is the MTU.
func tooBigMTU(m unix.SocketControlMessage) (int, bool) {
	isErr := (m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_RECVERR) ||
		(m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_RECVERR)
	if !isErr || len(m.Data) < 12 || syscall.Errno(binary.NativeEndian.Uint32(m.Data)) != unix.EMSGSIZE {
		return 0, false
	}
	origin, typ, code := m.Data[4], m.Data[5], m.Data[6]
	if !(origin == eeOriginICMP && typ == icmpUnreach && code == 4) && !(origin == eeOriginICMP6 && typ == icmp6TooBig) {
		return 0, false
	}
	return int(binary.NativeEndian.Uint32(m.Data[8:12])), true
}

func sockaddrAddrPort(sa unix.Sockaddr) netip.AddrPort {
	switch a := sa.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port))
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(a.Addr).Unmap(), uint16(a.Port))
	}
	return netip.AddrPort{}
}

func saveSYN(l net.Listener) bool {
	tl, ok := l.(*net.TCPListener)
	if !ok {
		return false
	}
	raw, err := tl.SyscallConn()
	if err != nil {
		return false
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_SAVE_SYN, 1)
	}); err != nil {
		return false
	}
	return serr == nil
}

// synMSS reads TCP_SAVED_SYN, which x/sys/unix has no byte-slice getter for.
func synMSS(c net.Conn) (int, bool) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return 0, false
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return 0, false
	}
	buf := make([]byte, 128)
	n := uint32(len(buf))
	var errno syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.IPPROTO_TCP, unix.TCP_SAVED_SYN,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0)
	}); err != nil || errno != 0 || n == 0 || int(n) > len(buf) {
		return 0, false
	}
	return mssOption(buf[:n])
}

func tooBigVisible(string) bool { return true }

func keepFragSizes(c syscall.Conn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var v4, v6 error
	if cerr := raw.Control(func(fd uintptr) {
		v4 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVFRAGSIZE, 1)
		v6 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVFRAGSIZE, 1)
	}); cerr != nil {
		return false
	}
	return v4 == nil || v6 == nil
}

func readFrag(pc net.PacketConn, b []byte) (int, net.Addr, int, error) {
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		n, from, err := pc.ReadFrom(b)
		return n, from, -1, err
	}
	var oob [64]byte
	n, oobn, _, from, err := uc.ReadMsgUDP(b, oob[:])
	if err != nil {
		return n, nil, -1, err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return n, from, -1, nil
	}
	for _, m := range msgs {
		v4 := m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_RECVFRAGSIZE
		v6 := m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_RECVFRAGSIZE
		if (v4 || v6) && len(m.Data) >= 4 {
			return n, from, int(binary.NativeEndian.Uint32(m.Data)), nil
		}
	}
	return n, from, 0, nil
}
