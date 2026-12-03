//go:build !windows

package ports

// A reset to a SYN fails the connect at once.
const (
	resetResends = 0
	resetGap     = 0
)
