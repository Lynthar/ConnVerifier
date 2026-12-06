package netx

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// forceReadBuffer takes n past net.core.rmem_max where the process may
// (CAP_NET_ADMIN); without that right it leaves the buffer as it is.
func forceReadBuffer(c syscall.Conn, n int) {
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	raw.Control(func(fd uintptr) {
		if got, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF); err == nil && got/2 < n {
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, n)
		}
	})
}
