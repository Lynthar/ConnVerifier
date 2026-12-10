package netenv

import "testing"

func TestListenDropsCounter(t *testing.T) {
	const sample = "IpExt: ListenDrops\nIpExt: 99\nTcpExt: SyncookiesSent ListenOverflows ListenDrops TCPFastOpenActive\n"
	for _, tt := range []struct {
		values string
		want   uint64
		ok     bool
	}{
		{"TcpExt: 1 8 4294967301 0", 4294967301, true},
		{"TcpExt: 0 0 0 0", 0, true},
		{"TcpExt: 1 8", 0, false},
		{"TcpExt: 1 8 x 0", 0, false},
		{"", 0, false},
	} {
		if n, ok := snmpCounter(sample+tt.values, "TcpExt:", "ListenDrops"); n != tt.want || ok != tt.ok {
			t.Errorf("listen drops with %q = %d, %v; want %d, %v", tt.values, n, ok, tt.want, tt.ok)
		}
	}
}
