package netenv

import "golang.org/x/sys/unix"

func flowLimit() (uint64, bool) {
	n, err := unix.SysctlUint32("net.necp.max_flows_per_client")
	return uint64(n), err == nil && n > 0
}
