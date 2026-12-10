//go:build !unix && !windows

package netx

import (
	"errors"
	"syscall"
)

func sharePort(string, string, syscall.RawConn) error { return errors.ErrUnsupported }
