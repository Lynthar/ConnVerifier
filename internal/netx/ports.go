package netx

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// OriginalPort returns the destination port c's client dialed, before a firewall
// redirect sent the connection to this listener (Linux SO_ORIGINAL_DST). Without
// a redirect it is the listener's own port.
//
// # Errors
//
// errors.ErrUnsupported where the platform cannot tell; a node then offers no
// port checks, because every probe would look as if it reached the listener's port.
func OriginalPort(c net.Conn) (int, error) {
	if o, ok := c.(interface{ OriginalPort() (int, bool) }); ok { // an in-memory test connection
		if p, ok := o.OriginalPort(); ok {
			return p, nil
		}
		return 0, errors.ErrUnsupported
	}
	return originalPort(c)
}

// DstConn is a UDP socket that tells each datagram's destination address and
// sends from a chosen source, so a reply leaves from the address a redirect
// delivered the request to and the redirect can map it back.
type DstConn interface {
	net.PacketConn
	// ReadFromDst is ReadFrom that also returns the datagram's destination; dst
	// is invalid when the kernel did not say.
	ReadFromDst(b []byte) (n int, from netip.AddrPort, dst netip.Addr, err error)
	// WriteToFrom sends b to to from src; an invalid src leaves it to routing.
	WriteToFrom(b []byte, to netip.AddrPort, src netip.Addr) error
}

// ListenDst opens a UDP socket on address that reports destinations.
//
// # Errors
//
// errors.ErrUnsupported off Linux.
func ListenDst(ctx context.Context, address string) (DstConn, error) {
	return listenDst(ctx, address)
}

// DialFrom dials remote over TCP from the local port of local, which other
// sockets of this process may share, each with a different remote: that keeps a
// carrier-grade NAT's external ports for this host few. keepalive is off.
//
// # Errors
//
// An error for which IsPortTaken is true when the local port cannot be shared
// now; errors.ErrUnsupported where the platform cannot share ports at all.
func DialFrom(ctx context.Context, local netip.AddrPort, remote string, timeout time.Duration) (*net.TCPConn, error) {
	d := net.Dialer{Timeout: timeout, KeepAlive: -1, LocalAddr: net.TCPAddrFromAddrPort(local), Control: sharePort}
	c, err := d.DialContext(ctx, "tcp", remote)
	if err != nil {
		return nil, err
	}
	return c.(*net.TCPConn), nil
}

// IsPortTaken reports whether a DialFrom failed because another socket holds its
// local port in a way this one cannot share.
func IsPortTaken(err error) bool { return errors.Is(err, portTaken) }
