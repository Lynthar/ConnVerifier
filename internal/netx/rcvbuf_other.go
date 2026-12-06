//go:build !linux

package netx

import "syscall"

func forceReadBuffer(syscall.Conn, int) {}
