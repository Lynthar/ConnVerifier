package netx

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// Winsock2.h: WSAEMFILE 10024, WSAEADDRNOTAVAIL 10049, WSAENOBUFS 10055,
// WSAECONNREFUSED 10061, WSAENETUNREACH 10051, WSAEHOSTUNREACH 10065;
// package syscall does not name them on Windows.
var resourceErrnos = []error{syscall.Errno(10024), syscall.Errno(10049), syscall.Errno(10055)}

var refused error = syscall.Errno(10061)
var reset error = syscall.WSAECONNRESET
var portTaken error = windows.WSAEADDRINUSE
var portDenied error = windows.WSAEACCES

var unreachable = []error{syscall.Errno(10065), syscall.Errno(10051)}
