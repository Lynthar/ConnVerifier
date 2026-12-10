package netenv

import (
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// ListenDrops returns the Linux host's count of TCP listen drops, including listen queue overflows.
func ListenDrops() (uint64, bool) {
	if runtime.GOOS != "linux" {
		return 0, false
	}
	b, err := os.ReadFile("/proc/net/netstat")
	if err != nil {
		return 0, false
	}
	return snmpCounter(string(b), "TcpExt:", "ListenDrops")
}

// Linux prints each section of /proc/net/{snmp,netstat} as a row of names followed by its values.
func snmpCounter(text, section, name string) (uint64, bool) {
	var names []string
	for line := range strings.SplitSeq(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != section {
			continue
		}
		if names == nil {
			names = fields
			continue
		}
		if i := slices.Index(names, name); i >= 0 && i < len(fields) {
			n, err := strconv.ParseUint(fields[i], 10, 64)
			return n, err == nil
		}
		break
	}
	return 0, false
}
