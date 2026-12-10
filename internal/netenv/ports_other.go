//go:build !linux && !darwin

package netenv

func ephemeralRange() (int, int, bool) { return 0, 0, false }
