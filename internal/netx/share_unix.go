//go:build unix

package netx

import (
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

var portTaken error = syscall.EADDRINUSE

// sharePort lets sockets of this process connect from one local port. Linux
// needs SO_REUSEADDR only; the BSDs refuse a second bind before the first socket
// connects unless SO_REUSEPORT is set too (measured on macOS).
func sharePort(_, _ string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		if serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); serr != nil {
			return
		}
		if runtime.GOOS != "linux" {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		}
	})
	if err != nil {
		return err
	}
	return serr
}
