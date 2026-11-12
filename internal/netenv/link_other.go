//go:build !linux && !darwin

package netenv

func link(string) (LinkCounts, bool) { return LinkCounts{}, false }
