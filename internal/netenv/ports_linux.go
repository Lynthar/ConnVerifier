package netenv

import (
	"fmt"
	"os"
)

func ephemeralRange() (int, int, bool) {
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return 0, 0, false
	}
	return parsePortRange(string(data))
}

// parsePortRange reads "first last" as /proc prints it.
func parsePortRange(s string) (first, last int, ok bool) {
	if _, err := fmt.Sscan(s, &first, &last); err != nil || last < first {
		return 0, 0, false
	}
	return first, last, true
}
