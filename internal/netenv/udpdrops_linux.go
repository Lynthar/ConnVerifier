package netenv

import (
	"os"
	"strconv"
	"strings"
)

func udpDrops() (uint64, bool) {
	v4, err := os.ReadFile("/proc/net/snmp")
	if err != nil {
		return 0, false
	}
	n, ok := snmpUDPDrops(string(v4))
	if v6, err := os.ReadFile("/proc/net/snmp6"); err == nil {
		n += snmp6UDPDrops(string(v6))
	}
	return n, ok
}

// snmpUDPDrops reads RcvbufErrors from /proc/net/snmp: a line naming the Udp
// counters, then a line with their values.
func snmpUDPDrops(text string) (uint64, bool) {
	var names []string
	for line := range strings.SplitSeq(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "Udp:" {
			continue
		}
		if names == nil {
			names = f
			continue
		}
		for i, name := range names {
			if name == "RcvbufErrors" && i < len(f) {
				n, err := strconv.ParseUint(f[i], 10, 64)
				return n, err == nil
			}
		}
	}
	return 0, false
}

// snmp6UDPDrops reads Udp6RcvbufErrors from /proc/net/snmp6, a name and a value a
// line; 0 when the host has no IPv6.
func snmp6UDPDrops(text string) uint64 {
	for line := range strings.SplitSeq(text, "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "Udp6RcvbufErrors" {
			n, _ := strconv.ParseUint(f[1], 10, 64)
			return n
		}
	}
	return 0
}
