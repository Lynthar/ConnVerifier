package netenv

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func link(name string) (LinkCounts, bool) { return sysfsLink("/sys/class/net", name) }

// sysfsLink reads interface name's byte counters from the sysfs tree at root.
func sysfsLink(root, name string) (LinkCounts, bool) {
	read := func(f string) (uint64, bool) {
		b, err := os.ReadFile(filepath.Join(root, name, "statistics", f))
		if err != nil {
			return 0, false
		}
		n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		return n, err == nil
	}
	rx, ok1 := read("rx_bytes")
	tx, ok2 := read("tx_bytes")
	return LinkCounts{Received: rx, Sent: tx}, ok1 && ok2
}
