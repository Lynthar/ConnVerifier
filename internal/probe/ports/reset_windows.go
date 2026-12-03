package ports

import "time"

// Windows answers a reset to a SYN by sending the SYN again: four times, each
// half a second after the reset before it (measured on Windows 11).
const (
	resetResends = 4
	resetGap     = 500 * time.Millisecond
)
