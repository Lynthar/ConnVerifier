//go:build unix

package netenv

import "syscall"

const noRouteErrno = syscall.ENETUNREACH
