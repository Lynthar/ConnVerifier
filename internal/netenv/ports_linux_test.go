package netenv

import "testing"

func TestParsePortRange(t *testing.T) {
	tests := []struct {
		in          string
		first, last int
		ok          bool
	}{
		{"32768\t60999\n", 32768, 60999, true},
		{"1024 65535", 1024, 65535, true},
		{"60999 32768", 0, 0, false},
		{"garbage", 0, 0, false},
	}
	for _, tt := range tests {
		if first, last, ok := parsePortRange(tt.in); first != tt.first || last != tt.last || ok != tt.ok {
			t.Errorf("parsePortRange(%q) = %d..%d, %v; want %d..%d, %v", tt.in, first, last, ok, tt.first, tt.last, tt.ok)
		}
	}
}
