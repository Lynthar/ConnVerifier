package udpstp

import (
	"math"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

func TestTableRates(t *testing.T) {
	table := Table()
	if len(table) != Rows {
		t.Fatalf("the table has %d rows, want %d", len(table), Rows)
	}
	for n, r := range table {
		want := float64(n) * 1e6
		switch {
		case n == 0:
			want = 0.5e6
		case n > FastRows:
			want = 1e9 + float64(n-FastRows)*1e8
		}
		for _, ipv6 := range []bool{false, true} {
			if got := BitRate(r, ipv6); math.Abs(got-want) > 1 {
				t.Errorf("row %d (IPv6 %v) sends %.0f bit/s, want %.0f", n, ipv6, got, want)
			}
		}
		if !Valid(r) {
			t.Errorf("row %d is not a valid rate: %+v", n, r)
		}
	}
	// Rows as the reference implementation prints its own table without jumbo sizes.
	for n, want := range map[int]protocol.UDPSTPRate{
		7:    {Interval2: 1000, Addon2: 847},
		992:  {Interval1: 100, Payload1: 1222, Burst1: 9, Interval2: 1000, Payload2: 1222, Burst2: 9, Addon2: 222},
		1000: {Interval1: 100, Payload1: 1222, Burst1: 10},
		1090: {Interval1: 100, Payload1: 1222, Burst1: 100},
	} {
		if table[n] != want {
			t.Errorf("row %d is %+v, want %+v", n, table[n], want)
		}
	}
}

func TestValidRate(t *testing.T) {
	for _, tc := range []struct {
		name string
		rate protocol.UDPSTPRate
		want bool
	}{
		{"the reference's first row: one datagram of random size every 50 ms", protocol.UDPSTPRate{Interval2: 50_000, Addon2: 1222 | protocol.UDPSTPRandomSize}, true},
		{"nothing to send", protocol.UDPSTPRate{}, true},
		{"a datagram past the longest packet", protocol.UDPSTPRate{Interval1: 100, Payload1: 1223, Burst1: 1}, false},
		{"a jumbo datagram", protocol.UDPSTPRate{Interval1: 100, Payload1: 8972, Burst1: 10}, false},
		{"a datagram shorter than its header", protocol.UDPSTPRate{Interval2: 1000, Addon2: 31}, false},
		{"a burst of 101", protocol.UDPSTPRate{Interval1: 100, Payload1: 1222, Burst1: 101}, false},
		{"bursts 50 µs apart", protocol.UDPSTPRate{Interval1: 50, Payload1: 1222, Burst1: 1}, false},
		{"a burst of nothing", protocol.UDPSTPRate{Interval1: 100, Burst1: 3}, false},
	} {
		if got := Valid(tc.rate); got != tc.want {
			t.Errorf("%s: valid %v, want %v", tc.name, got, tc.want)
		}
	}
}
