//go:build !linux && !darwin && !windows

package netx

import (
	"errors"
	"net"
	"syscall"
)

func probeMTU(syscall.Conn) (bool, error) { return false, errors.ErrUnsupported }

func tooBigs(syscall.Conn) []TooBig { return nil }

func saveSYN(net.Listener) bool { return false }

func synMSS(net.Conn) (int, bool) { return 0, false }

func tooBigVisible(string) bool { return false }
