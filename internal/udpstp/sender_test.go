package udpstp

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/clock"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

// sink collects the Load PDUs a sender writes.
type sink struct {
	mu    sync.Mutex
	loads []protocol.UDPSTPLoad
	sizes []int
	fail  func(n int) bool // refuse the n-th write
	n     int
}

func (k *sink) write(b []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.n++
	if k.fail != nil && k.fail(k.n) {
		return errors.New("no buffer space")
	}
	h, err := protocol.ParseUDPSTPLoad(b)
	if err != nil {
		return err
	}
	k.loads, k.sizes = append(k.loads, h), append(k.sizes, len(b))
	return nil
}

func run(s *Sender, k *sink, d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	s.Run(ctx, k.write)
}

func TestSenderSendsTheRate(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		rate := Table()[207] // both transmitters and a closing datagram
		s, k := NewSender(rate, ipv6, nil), &sink{}
		start := clock.Now()
		run(s, k, 300*time.Millisecond)
		elapsed := clock.Since(start).Seconds()
		st := s.Stats()

		full, closing := 1222, 847
		if ipv6 {
			full, closing = 1202, 827
		}
		for i, h := range k.loads {
			if h.Seq != uint32(i+1) || int(h.Size) != k.sizes[i] || (k.sizes[i] != full && k.sizes[i] != closing) || h.Action != protocol.UDPSTPTest {
				t.Fatalf("IPv6 %v: datagram %d has sequence %d, size %d (%d on the wire)", ipv6, i, h.Seq, h.Size, k.sizes[i])
			}
		}
		if st.Datagrams != uint64(len(k.loads)) || st.Refused != 0 || st.Spent {
			t.Errorf("IPv6 %v: stats %+v for %d datagrams", ipv6, st, len(k.loads))
		}
		// Offered follows the schedule whatever the host managed to send.
		if want := 207e6 / 8 * elapsed; float64(st.Offered) < 0.9*want || float64(st.Offered) > 1.05*want {
			t.Errorf("IPv6 %v: offered %d bytes in %.3f s, want about %.0f", ipv6, st.Offered, elapsed, want)
		}
		if st.Sent > st.Offered || st.Sent < st.Offered/4 {
			t.Errorf("IPv6 %v: sent %d of %d bytes offered", ipv6, st.Sent, st.Offered)
		}
	}
}

func TestSenderEchoesStatus(t *testing.T) {
	s, k := NewSender(Table()[10], false, nil), &sink{}
	done := make(chan struct{})
	go func() { run(s, k, 200*time.Millisecond); close(done) }()
	time.Sleep(60 * time.Millisecond)
	sent := protocol.UDPSTPTime{Sec: 77, Nsec: 5}
	s.Status(protocol.UDPSTPStatus{Seq: 3, Time: sent}, clock.Now()) // the first seen: two were lost
	<-done
	var before, after int
	for _, h := range k.loads {
		switch {
		case h.StatusTime == (protocol.UDPSTPTime{}):
			before++
			if h.HeldMs != 0 || h.StatusLost != 0 {
				t.Fatalf("before any Status PDU: held %d ms, lost %d", h.HeldMs, h.StatusLost)
			}
		case h.StatusTime == sent:
			after++
			if h.StatusLost != 2 || h.RxStopped {
				t.Fatalf("after the Status PDU: lost %d, stopped %v", h.StatusLost, h.RxStopped)
			}
		}
	}
	last := k.loads[len(k.loads)-1]
	if before == 0 || after == 0 || last.HeldMs < 50 || last.HeldMs > 400 {
		t.Errorf("%d PDUs before the echo, %d after, the last held %d ms", before, after, last.HeldMs)
	}
}

func TestSenderStops(t *testing.T) {
	s, k := NewSender(Table()[300], false, nil), &sink{}
	done := make(chan struct{})
	go func() { run(s, k, 5*time.Second); close(done) }()
	time.Sleep(30 * time.Millisecond)
	s.Stop(true)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the sender kept running after its last stopping PDU")
	}
	stops := 0
	for _, h := range k.loads {
		if h.Action == protocol.UDPSTPStop2 {
			stops++
		}
	}
	if last := k.loads[len(k.loads)-1]; stops != 1 || last.Action != protocol.UDPSTPStop2 {
		t.Errorf("%d stopping PDUs, the last PDU's action %d", stops, last.Action)
	}
}

// A stopping sender that is not told it is the last keeps saying so, one datagram
// a burst, until its context ends.
func TestSenderKeepsStopping(t *testing.T) {
	s, k := NewSender(Table()[1005], false, nil), &sink{} // 15 datagrams a burst
	s.Stop(false)
	run(s, k, 50*time.Millisecond)
	if len(k.loads) < 5 || len(k.loads) > 600 {
		t.Fatalf("%d stopping PDUs in 50 ms of bursts 100 µs apart", len(k.loads))
	}
	for _, h := range k.loads {
		if h.Action != protocol.UDPSTPStop2 {
			t.Fatal("a PDU after Stop does not say so")
		}
	}
}

// A sender whose budget runs out starts stopping by itself; saying so costs no
// budget. A datagram the system refused used budget but no sequence number.
func TestSenderBudgetAndRefusals(t *testing.T) {
	budget := 10 * 1222
	take := func(n int) int {
		g := min(n, budget)
		budget -= g
		return g
	}
	s, k := NewSender(Table()[100], false, take), &sink{fail: func(n int) bool { return n <= 10 && n%3 == 0 }}
	run(s, k, 100*time.Millisecond)
	st := s.Stats()
	if !st.Spent || st.Refused != 3 || budget != 0 {
		t.Fatalf("stats %+v, %d bytes of budget left", st, budget)
	}
	tests := 0
	for i, h := range k.loads {
		if h.Seq != uint32(i+1) {
			t.Fatalf("datagram %d has sequence number %d", i, h.Seq)
		}
		if h.Action == protocol.UDPSTPTest {
			tests++
		} else if i < 7 {
			t.Fatalf("datagram %d already says the test stops", i)
		}
	}
	if tests != 7 || len(k.loads) < 10 {
		t.Errorf("%d datagrams of the test and %d in all", tests, len(k.loads))
	}
}

func TestSenderRandomSizes(t *testing.T) {
	rate := protocol.UDPSTPRate{Interval2: 1000, Addon2: 1222 | protocol.UDPSTPRandomSize}
	s, k := NewSender(rate, false, nil), &sink{}
	run(s, k, 120*time.Millisecond)
	small, large := 0, 0
	for _, n := range k.sizes {
		if n < 52 || n > 1222 {
			t.Fatalf("a datagram of %d bytes", n)
		}
		if n < 400 {
			small++
		} else if n > 800 {
			large++
		}
	}
	if small == 0 || large == 0 {
		t.Errorf("%d datagrams, %d small and %d large", len(k.sizes), small, large)
	}
}
