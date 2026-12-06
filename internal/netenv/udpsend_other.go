//go:build !linux

package netenv

func udpSendErrors() (uint64, bool) { return 0, false }
