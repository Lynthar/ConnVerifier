//go:build !unix && !windows

package netx

import (
	"errors"
	"syscall"
)

var portTaken = errors.New("ports cannot be shared here")

func sharePort(string, string, syscall.RawConn) error { return errors.ErrUnsupported }
