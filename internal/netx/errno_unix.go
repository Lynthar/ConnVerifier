//go:build !windows

package netx

import "syscall"

var resourceErrnos = []error{syscall.EMFILE, syscall.ENFILE, syscall.EADDRNOTAVAIL, syscall.ENOBUFS}

var refused error = syscall.ECONNREFUSED
var reset error = syscall.ECONNRESET
var portTaken error = syscall.EADDRINUSE
var portDenied error = syscall.EACCES

var unreachable = []error{syscall.EHOSTUNREACH, syscall.ENETUNREACH}
