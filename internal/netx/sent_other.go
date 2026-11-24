//go:build !linux && !darwin && !windows

package netx

import "net"

func tcpSent(net.Conn) (sent, resent uint64, ok bool) { return 0, 0, false }

func tcpCounts(net.Conn) (TCPCount, bool) { return TCPCount{}, false }
