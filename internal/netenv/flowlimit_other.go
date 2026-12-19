//go:build !darwin

package netenv

func flowLimit() (uint64, bool) { return 0, false }
