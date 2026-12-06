//go:build !linux && !darwin

package netenv

func udpDrops() (uint64, bool) { return 0, false }
