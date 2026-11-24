//go:build !linux && !darwin && !windows

package netenv

func link(string) (LinkCounts, bool) { return LinkCounts{}, false }
