//go:build !unix && !windows

package netenv

func unroutable(error) bool { return false }
