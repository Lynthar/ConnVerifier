package netenv

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

// routeInterface asks the kernel, as `ip route get DST from SRC` does, which
// interface a datagram from local to remote leaves by: with policy or
// source-specific routing that need not be the interface holding local.
func routeInterface(local, remote netip.Addr) (net.Interface, bool) {
	if remote.IsLinkLocalUnicast() { // the socket's zone chose the interface
		return interfaceWith(local)
	}
	i, err := outputIndex(local, remote)
	if err != nil {
		return net.Interface{}, false
	}
	ifi, err := net.InterfaceByIndex(i)
	if err != nil {
		return net.Interface{}, false
	}
	return *ifi, true
}

func outputIndex(local, remote netip.Addr) (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return 0, err
	}
	defer syscall.Close(fd)
	if err := syscall.Sendto(fd, getRouteRequest(local, remote), 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return 0, err
	}
	buf := make([]byte, 4096)
	n, _, err := syscall.Recvfrom(fd, buf, 0)
	if err != nil {
		return 0, err
	}
	msgs, err := syscall.ParseNetlinkMessage(buf[:n])
	if err != nil {
		return 0, err
	}
	for _, m := range msgs {
		switch m.Header.Type {
		case syscall.NLMSG_ERROR:
			if len(m.Data) >= 4 {
				if errno := int32(binary.NativeEndian.Uint32(m.Data)); errno < 0 {
					return 0, syscall.Errno(-errno)
				}
			}
		case syscall.RTM_NEWROUTE:
			attrs, err := syscall.ParseNetlinkRouteAttr(&m)
			if err != nil {
				return 0, err
			}
			for _, a := range attrs {
				if a.Attr.Type == syscall.RTA_OIF && len(a.Value) >= 4 {
					return int(binary.NativeEndian.Uint32(a.Value)), nil
				}
			}
		}
	}
	return 0, errors.New("netlink: no output interface in the answer")
}

// getRouteRequest is an RTM_GETROUTE message for one destination and source.
func getRouteRequest(local, remote netip.Addr) []byte {
	family := syscall.AF_INET
	if remote.Is6() {
		family = syscall.AF_INET6
	}
	dst, src := remote.AsSlice(), local.AsSlice()
	rt := syscall.RtMsg{Family: uint8(family), Dst_len: uint8(8 * len(dst)), Src_len: uint8(8 * len(src))}
	b := make([]byte, syscall.NLMSG_HDRLEN, 128)
	b = append(b, unsafe.Slice((*byte)(unsafe.Pointer(&rt)), syscall.SizeofRtMsg)...)
	for _, a := range []struct {
		typ uint16
		v   []byte
	}{{syscall.RTA_DST, dst}, {syscall.RTA_SRC, src}} {
		var h [syscall.SizeofRtAttr]byte
		binary.NativeEndian.PutUint16(h[0:2], uint16(syscall.SizeofRtAttr+len(a.v)))
		binary.NativeEndian.PutUint16(h[2:4], a.typ)
		b = append(append(b, h[:]...), a.v...) // 4 or 16 bytes: already aligned
	}
	hdr := syscall.NlMsghdr{Len: uint32(len(b)), Type: syscall.RTM_GETROUTE, Flags: syscall.NLM_F_REQUEST, Seq: 1}
	copy(b, unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), syscall.NLMSG_HDRLEN))
	return b
}
