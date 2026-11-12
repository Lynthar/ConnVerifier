package netenv

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

// unroutable reports whether a UDP connect failed for want of a route or of an
// address to send from, rather than for a fault of this process.
func unroutable(err error) bool {
	for _, e := range []syscall.Errno{windows.WSAENETUNREACH, windows.WSAEHOSTUNREACH, windows.WSAEAFNOSUPPORT, windows.WSAEADDRNOTAVAIL} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
