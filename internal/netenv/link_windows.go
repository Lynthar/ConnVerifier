package netenv

import (
	"net"

	"golang.org/x/sys/windows"
)

// link reads the counters at the top of the interface's filter stack: what the IP
// stack handed it and got from it.
func link(name string) (LinkCounts, bool) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return LinkCounts{}, false
	}
	row := windows.MibIfRow2{InterfaceIndex: uint32(ifi.Index)}
	if windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row) != nil {
		return LinkCounts{}, false
	}
	return LinkCounts{Received: row.InOctets, Sent: row.OutOctets}, true
}
