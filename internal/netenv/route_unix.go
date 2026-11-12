//go:build unix

package netenv

import (
	"errors"
	"syscall"
)

// unroutable reports whether a UDP connect failed for want of a route or of an
// address to send from, rather than for a fault of this process.
func unroutable(err error) bool {
	for _, e := range []syscall.Errno{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EAFNOSUPPORT, syscall.EADDRNOTAVAIL} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
