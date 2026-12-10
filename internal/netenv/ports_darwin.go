package netenv

import "syscall"

func ephemeralRange() (int, int, bool) {
	first, err1 := syscall.SysctlUint32("net.inet.ip.portrange.first")
	last, err2 := syscall.SysctlUint32("net.inet.ip.portrange.last")
	if err1 != nil || err2 != nil || last < first {
		return 0, 0, false
	}
	return int(first), int(last), true
}
