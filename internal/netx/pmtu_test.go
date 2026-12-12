package netx

import "testing"

func TestMSSOption(t *testing.T) {
	ipv4 := func(opts ...byte) []byte {
		b := make([]byte, 20+20+len(opts))
		b[0], b[9] = 0x45, 6
		b[20+12] = byte((20+len(opts))/4) << 4
		copy(b[40:], opts)
		return b
	}
	ipv6 := func(opts ...byte) []byte {
		b := make([]byte, 40+20+len(opts))
		b[0], b[6] = 0x60, 6
		b[40+12] = byte((20+len(opts))/4) << 4
		copy(b[60:], opts)
		return b
	}
	for _, tt := range []struct {
		name string
		syn  []byte
		mss  int
		ok   bool
	}{
		{"IPv4, MSS first", ipv4(2, 4, 0x05, 0xb4, 1, 1, 4, 2), 1460, true},
		{"IPv6, after NOPs and SACK permitted", ipv6(1, 1, 4, 2, 2, 4, 0x05, 0x8c), 1420, true},
		{"no MSS", ipv4(1, 1, 4, 2), 0, false},
		{"end of options before MSS", ipv4(0, 0, 2, 4, 0x05, 0xb4, 1, 1), 0, false},
		{"option overruns the header", ipv4(1, 1, 8, 10), 0, false},
		{"IPv6 extension header", func() []byte { b := ipv6(2, 4, 0x05, 0xb4); b[6] = 0; return b }(), 0, false},
		{"truncated", ipv4(2, 4, 0x05, 0xb4)[:30], 0, false},
	} {
		if mss, ok := mssOption(tt.syn); mss != tt.mss || ok != tt.ok {
			t.Errorf("%s: mssOption = %d, %v; want %d, %v", tt.name, mss, ok, tt.mss, tt.ok)
		}
	}
}
