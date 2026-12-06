// Package udpstp is what both ends of a UDP Speed Test Protocol test share: the
// sending rate table, the rate search of RFC 9097, a paced sender of Load PDUs and
// a receiver that turns them into feedback. It opens no sockets.
package udpstp

import (
	"time"

	"github.com/Lynthar/ConnVerifier/internal/clock"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

const (
	// MaxPacket is the longest IP packet a test sends: short enough to cross
	// tunnels without fragmenting.
	MaxPacket = 1250
	// Rows is the table's length; FastRows of them, up to 1 Gbit/s, are a megabit
	// per second apart, the rest 100 Mbit/s apart up to 10 Gbit/s.
	Rows     = 1091
	FastRows = 1000

	udpIPv4     = 28 // UDP and IPv4 headers
	ipv6Extra   = 20 // what an IPv6 header has over IPv4's
	fullPayload = MaxPacket - udpIPv4
	fastTick    = 100  // microseconds between the first transmitter's bursts
	slowTick    = 1000 // and between the second's
	maxBurst    = 100
)

// Table returns the sending rate table of RFC 9097 section 8.1: row 0 sends
// 0.5 Mbit/s of IP packets, row n up to 1000 n Mbit/s, row 1000+n (1+n/10) Gbit/s.
// Sizes are IPv4's; over IPv6 a sender takes 20 bytes off each datagram.
func Table() []protocol.UDPSTPRate {
	t := make([]protocol.UDPSTPRate, Rows)
	t[0] = protocol.UDPSTPRate{Interval2: 20_000, Addon2: fullPayload}
	for n := 1; n <= FastRows; n++ {
		// 100 Mbit/s for each full datagram per fast tick, 10 for each per slow
		// tick, and a closing datagram of 125 bytes for each megabit left.
		hundreds, tens, ones := uint32(n/100), uint32(n/10%10), uint32(n%10)
		var r protocol.UDPSTPRate
		if hundreds > 0 {
			r.Interval1, r.Payload1, r.Burst1 = fastTick, fullPayload, hundreds
		}
		if tens > 0 || ones > 0 {
			r.Interval2 = slowTick
		}
		if tens > 0 {
			r.Payload2, r.Burst2 = fullPayload, tens
		}
		if ones > 0 {
			r.Addon2 = ones*125 - udpIPv4
		}
		t[n] = r
	}
	for n := FastRows + 1; n < Rows; n++ {
		t[n] = protocol.UDPSTPRate{Interval1: fastTick, Payload1: fullPayload, Burst1: uint32(10 + n - FastRows)}
	}
	return t
}

// Valid reports whether r is a rate this package sends at: intervals of at least
// 100 µs, bursts of at most 100 datagrams, and no datagram over MaxPacket. A client
// refuses a server's rate that is not.
func Valid(r protocol.UDPSTPRate) bool {
	sizes := []uint32{r.Payload1, r.Payload2, r.Addon2 &^ protocol.UDPSTPRandomSize}
	for _, s := range sizes {
		if s > fullPayload || (s != 0 && s < protocol.UDPSTPLoadLen) {
			return false
		}
	}
	interval := func(us, payload, burst uint32) bool {
		return us == 0 || (us >= fastTick && us <= 1_000_000 && burst <= maxBurst && (payload != 0 || burst == 0))
	}
	return interval(r.Interval1, r.Payload1, r.Burst1) && interval(r.Interval2, r.Payload2, r.Burst2)
}

// BitRate is the IP-layer bit rate of r in bits per second, over IPv4 or IPv6. A
// datagram of random size counts as the mean of its range.
func BitRate(r protocol.UDPSTPRate, ipv6 bool) float64 {
	packet := func(payload uint32) float64 {
		if payload == 0 {
			return 0
		}
		random := payload&protocol.UDPSTPRandomSize != 0
		n := float64(wireSize(payload&^protocol.UDPSTPRandomSize, ipv6))
		if random {
			n = (n + float64(minSize(ipv6))) / 2
		}
		header := udpIPv4
		if ipv6 {
			header += ipv6Extra
		}
		return 8 * (n + float64(header))
	}
	var bps float64
	if r.Interval1 > 0 {
		bps += packet(r.Payload1) * float64(r.Burst1) * 1e6 / float64(r.Interval1)
	}
	if r.Interval2 > 0 {
		bps += (packet(r.Payload2)*float64(r.Burst2) + packet(r.Addon2)) * 1e6 / float64(r.Interval2)
	}
	return bps
}

// wireSize is the UDP payload a sender puts on the wire for a size from a rate:
// the size itself over IPv4, 20 bytes less over IPv6 when that leaves room for the
// header — so the IP packet is as long either way.
func wireSize(payload uint32, ipv6 bool) int {
	if ipv6 && payload >= protocol.UDPSTPLoadLen+ipv6Extra {
		payload -= ipv6Extra
	}
	return int(payload)
}

// minSize is the least UDP payload of a datagram of random size.
func minSize(ipv6 bool) int {
	if ipv6 {
		return protocol.UDPSTPLoadLen
	}
	return protocol.UDPSTPLoadLen + ipv6Extra
}

// IPBytes is the IP packet of a datagram with that UDP payload.
func IPBytes(payload int, ipv6 bool) int {
	if ipv6 {
		return payload + udpIPv4 + ipv6Extra
	}
	return payload + udpIPv4
}

// epoch anchors the timestamps PDUs carry. They must not step: delay variation is
// each PDU's delay above the least seen, and a wall clock set back mid-test would
// leave a false minimum that every later PDU reads tens of milliseconds above.
var epoch = clock.Now()

// stamp is t as a PDU timestamp: the wall clock at the process's start plus the
// time elapsed since on the clock that only goes forward.
func stamp(t time.Time) protocol.UDPSTPTime {
	return protocol.UDPSTPTimeOf(epoch.Add(t.Sub(epoch)))
}

// Params are the settings of one test's rate search and feedback.
type Params struct {
	LowThresh      uint32        // delay variation below which the rate goes up, ms
	UpperThresh    uint32        // delay variation above which it comes down, ms
	SeqErrThresh   uint32        // sequence errors a trial interval may have
	SlowAdjThresh  int           // consecutive bad trial intervals that confirm congestion
	HighSpeedDelta int           // rows a fast step moves
	TrialInt       time.Duration // feedback interval
	SubInt         time.Duration // sub-interval
	Duration       time.Duration // test length
}

// Defaults are the values RFC 9097 and RFC 9946 give.
var Defaults = Params{
	LowThresh: 30, UpperThresh: 90, SeqErrThresh: 10, SlowAdjThresh: 3, HighSpeedDelta: 10,
	TrialInt: 50 * time.Millisecond, SubInt: time.Second, Duration: 10 * time.Second,
}
