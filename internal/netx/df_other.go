//go:build !darwin && !windows

package netx

import "syscall"

// dontFragment leaves the socket as it is: Linux sends UDP over IPv4 with DF by
// default (IP_PMTUDISC_WANT).
func dontFragment(string, string, syscall.RawConn) error { return nil }

func sendsDF(string) bool { return true }
