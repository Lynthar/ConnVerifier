package netenv

import (
	"os"
	"strconv"
	"strings"
)

func udpDrops() (uint64, bool) { return udpCounter("RcvbufErrors") }

func udpSendErrors() (uint64, bool) { return udpCounter("SndbufErrors") }

// udpCounter sums one of the kernel's UDP counters over both families; false when
// the IPv4 table cannot be read.
func udpCounter(name string) (uint64, bool) {
	v4, err := os.ReadFile("/proc/net/snmp")
	if err != nil {
		return 0, false
	}
	n, ok := snmpUDP(string(v4), name)
	if v6, err := os.ReadFile("/proc/net/snmp6"); err == nil {
		n += snmp6UDP(string(v6), name)
	}
	return n, ok
}

// snmpUDP reads the counter named name from /proc/net/snmp: a line naming the Udp
// counters, then a line with their values.
func snmpUDP(text, name string) (uint64, bool) {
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
		for i, n := range names {
			if n == name && i < len(f) {
				v, err := strconv.ParseUint(f[i], 10, 64)
				return v, err == nil
			}
		}
	}
	return 0, false
}

// snmp6UDP reads Udp6 followed by name from /proc/net/snmp6, a name and a value a
// line; 0 when the host has no IPv6.
func snmp6UDP(text, name string) uint64 {
	for line := range strings.SplitSeq(text, "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "Udp6"+name {
			v, _ := strconv.ParseUint(f[1], 10, 64)
			return v
		}
	}
	return 0
}
