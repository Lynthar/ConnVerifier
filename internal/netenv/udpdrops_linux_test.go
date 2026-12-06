package netenv

import "testing"

func TestSNMPUDPDrops(t *testing.T) {
	const snmp = `Tcp: RtoAlgorithm RtoMin RtoMax MaxConn
Tcp: 1 200 120000 -1
Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors
Udp: 21689666 6032 162477 7465424 162475 14 0 0 0
UdpLite: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors
UdpLite: 0 0 0 0 7 0 0 0 0
`
	if n, ok := snmpUDPDrops(snmp); !ok || n != 162475 {
		t.Errorf("RcvbufErrors read as %d %v", n, ok)
	}
	if _, ok := snmpUDPDrops("Udp: InDatagrams NoPorts\nUdp: 1 2\n"); ok {
		t.Error("a table without the counter gave one")
	}
	if n := snmp6UDPDrops("Udp6InDatagrams 5\nUdp6RcvbufErrors 9\nUdpLite6RcvbufErrors 3\n"); n != 9 {
		t.Errorf("Udp6RcvbufErrors read as %d", n)
	}
}
