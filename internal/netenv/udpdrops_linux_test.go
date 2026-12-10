package netenv

import "testing"

func TestSNMPUDP(t *testing.T) {
	const snmp = `Tcp: RtoAlgorithm RtoMin RtoMax MaxConn
Tcp: 1 200 120000 -1
Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors
Udp: 21689666 6032 162477 7465424 162475 14 0 0 0
UdpLite: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors
UdpLite: 0 0 0 0 7 0 0 0 0
`
	if n, ok := snmpCounter(snmp, "Udp:", "RcvbufErrors"); !ok || n != 162475 {
		t.Errorf("RcvbufErrors read as %d %v", n, ok)
	}
	if n, ok := snmpCounter(snmp, "Udp:", "SndbufErrors"); !ok || n != 14 {
		t.Errorf("SndbufErrors read as %d %v", n, ok)
	}
	if _, ok := snmpCounter("Udp: InDatagrams NoPorts\nUdp: 1 2\n", "Udp:", "RcvbufErrors"); ok {
		t.Error("a table without the counter gave one")
	}
	const snmp6 = "Udp6InDatagrams 5\nUdp6RcvbufErrors 9\nUdp6SndbufErrors 4\nUdpLite6RcvbufErrors 3\n"
	if n := snmp6UDP(snmp6, "RcvbufErrors"); n != 9 {
		t.Errorf("Udp6RcvbufErrors read as %d", n)
	}
	if n := snmp6UDP(snmp6, "SndbufErrors"); n != 4 {
		t.Errorf("Udp6SndbufErrors read as %d", n)
	}
}

func TestUDPSendErrorsReads(t *testing.T) {
	if _, ok := UDPSendErrors(); !ok {
		t.Error("this host's UDP send errors cannot be read")
	}
}
