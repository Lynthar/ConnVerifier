package netx

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// soOriginalDst is SO_ORIGINAL_DST at SOL_IP and IP6T_SO_ORIGINAL_DST at
// SOL_IPV6; both are 80.
const soOriginalDst = 80

func originalPort(c net.Conn) (int, error) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return 0, errors.ErrUnsupported
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}
	local, _ := netip.ParseAddrPort(c.LocalAddr().String())
	level, size := unix.SOL_IP, unix.SizeofSockaddrInet4
	if !local.Addr().Unmap().Is4() {
		level, size = unix.SOL_IPV6, unix.SizeofSockaddrInet6
	}
	var buf [unix.SizeofSockaddrInet6]byte
	var serr error
	if err := raw.Control(func(fd uintptr) {
		l := uint32(size)
		_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, uintptr(level), soOriginalDst,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&l)), 0)
		if e != 0 {
			serr = e
		}
	}); err != nil {
		return 0, err
	}
	if serr != nil {
		return 0, serr
	}
	return int(binary.BigEndian.Uint16(buf[2:4])), nil // sin_port and sin6_port, network order
}

type dstConn struct {
	*net.UDPConn
}

func listenDst(ctx context.Context, address string) (DstConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			// A dual-stack socket takes IPv4 options for its IPv4 traffic; on an
			// IPv4 socket the IPv6 one fails harmlessly.
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
			unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(ctx, "udp", address)
	if err != nil {
		return nil, err
	}
	return dstConn{pc.(*net.UDPConn)}, nil
}

func (c dstConn) ReadFromDst(b []byte) (int, netip.AddrPort, netip.Addr, error) {
	var oob [128]byte
	n, oobn, _, from, err := c.ReadMsgUDPAddrPort(b, oob[:])
	if err != nil {
		return n, from, netip.Addr{}, err
	}
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	msgs, _ := unix.ParseSocketControlMessage(oob[:oobn])
	for _, m := range msgs {
		switch {
		case m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= unix.SizeofInet4Pktinfo:
			info := (*unix.Inet4Pktinfo)(unsafe.Pointer(&m.Data[0]))
			return n, from, netip.AddrFrom4(info.Addr), nil
		case m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_PKTINFO && len(m.Data) >= unix.SizeofInet6Pktinfo:
			info := (*unix.Inet6Pktinfo)(unsafe.Pointer(&m.Data[0]))
			return n, from, netip.AddrFrom16(info.Addr).Unmap(), nil
		}
	}
	return n, from, netip.Addr{}, nil
}

func (c dstConn) WriteToFrom(b []byte, to netip.AddrPort, src netip.Addr) error {
	var oob []byte
	switch {
	case !src.IsValid():
	case src.Is4():
		oob = unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: src.As4()})
	default:
		oob = unix.PktInfo6(&unix.Inet6Pktinfo{Addr: src.As16()})
	}
	_, _, err := c.WriteMsgUDPAddrPort(b, oob, to)
	return err
}
