//go:build !linux

package netx

import (
	"net"
	"syscall"
)

func keepFragSizes(syscall.Conn) bool { return false }

func readFrag(pc net.PacketConn, b []byte) (int, net.Addr, int, error) {
	n, from, err := pc.ReadFrom(b)
	return n, from, -1, err
}
