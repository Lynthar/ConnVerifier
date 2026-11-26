package netx

import (
	"syscall"

	"golang.org/x/sys/windows"
)

var portTaken error = windows.WSAEADDRINUSE

func sharePort(_, _ string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
	})
	if err != nil {
		return err
	}
	return serr
}
