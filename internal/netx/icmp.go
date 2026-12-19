//go:build !windows

package netx

import "golang.org/x/net/icmp"

// ListenICMP opens an ICMP echo socket for family "ipv4" or "ipv6": unprivileged
// where the system grants one, else raw where this process may open it (root or
// CAP_NET_RAW, as on a router), else the unprivileged socket's error.
//
// A raw socket (raw is true) receives every ICMP message the host does, so
// replies must be matched by echo identifier; it is written to at a *net.IPAddr.
// An unprivileged one is written to at a *net.UDPAddr. Linux grants it only to
// groups in net.ipv4.ping_group_range and replaces the echo identifier with its
// own, so its replies must be matched by sequence number.
func ListenICMP(family string) (c *icmp.PacketConn, raw bool, err error) {
	dgram, rawNet, addr := "udp4", "ip4:icmp", "0.0.0.0"
	if family == "ipv6" {
		dgram, rawNet, addr = "udp6", "ip6:ipv6-icmp", "::"
	}
	if c, err = icmp.ListenPacket(dgram, addr); err == nil {
		return c, false, nil
	}
	if rc, rerr := icmp.ListenPacket(rawNet, addr); rerr == nil {
		return rc, true, nil
	}
	return nil, false, err
}
