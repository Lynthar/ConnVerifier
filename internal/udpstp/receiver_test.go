package udpstp

import (
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/clock"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

var t0 = time.Unix(1_800_000_000, 0)

// load is a Load PDU sent at sent after t0 with that sequence number.
func load(seq uint32, sent time.Duration) protocol.UDPSTPLoad {
	return protocol.UDPSTPLoad{Seq: seq, Size: 1222, Time: protocol.UDPSTPTimeOf(t0.Add(sent))}
}

func ms(n int) time.Duration { return time.Duration(n) * time.Millisecond }

func TestReceiverSequence(t *testing.T) {
	for _, tc := range []struct {
		name string
		seqs []uint32
		want protocol.UDPSTPCounts // the sequence errors alone
	}{
		{"in order", []uint32{1, 2, 3, 4}, protocol.UDPSTPCounts{}},
		{"three missing", []uint32{1, 2, 6, 7}, protocol.UDPSTPCounts{Lost: 3}},
		{"the first ones missing", []uint32{4, 5}, protocol.UDPSTPCounts{Lost: 3}},
		{"one overtaken arrives late", []uint32{1, 3, 2, 4}, protocol.UDPSTPCounts{Reordered: 1}},
		{"one twice", []uint32{1, 2, 2, 3}, protocol.UDPSTPCounts{Duplicated: 1}},
		{"a late one twice", []uint32{1, 3, 2, 2}, protocol.UDPSTPCounts{Reordered: 1, Duplicated: 1}},
		{"one missing and one late", []uint32{1, 4, 2, 5}, protocol.UDPSTPCounts{Lost: 1, Reordered: 1}},
	} {
		r := NewReceiver(Defaults)
		for i, seq := range tc.seqs {
			r.Load(load(seq, ms(i)), t0.Add(ms(i+20)))
		}
		st, ok := r.Status(t0.Add(ms(50)))
		got := protocol.UDPSTPCounts{Lost: st.Trial.Lost, Reordered: st.Trial.Reordered, Duplicated: st.Trial.Duplicated}
		if !ok || got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
		if st.TrialDatagram != uint32(len(tc.seqs)) || st.TrialBytes != uint32(1222*len(tc.seqs)) {
			t.Errorf("%s: %d datagrams, %d bytes in the trial interval", tc.name, st.TrialDatagram, st.TrialBytes)
		}
	}
}

// Delay variation is each PDU's delay above the least seen, whatever the two
// clocks' offset; the first PDU sets the minimum and gives no sample.
func TestReceiverDelayVariation(t *testing.T) {
	r := NewReceiver(Defaults)
	const offset = -7 * time.Hour // the sender's clock is ahead
	for i, delay := range []int{40, 20, 20, 35, 110} {
		r.Load(load(uint32(i+1), ms(10*i)-offset), t0.Add(ms(10*i+delay)))
	}
	st, _ := r.Status(t0.Add(ms(200)))
	want := protocol.UDPSTPCounts{DelayVarMin: 0, DelayVarMax: 90, DelayVarSum: 0 + 0 + 15 + 90, DelayVarCount: 4}
	if st.Trial != want {
		t.Errorf("trial interval: %+v, want %+v", st.Trial, want)
	}
	if got := int64(st.ClockDeltaMin); got != (offset+ms(20)).Milliseconds() || !st.DelayMinUpd {
		t.Errorf("clock delta minimum %d ms, updated %v", got, st.DelayMinUpd)
	}
	if DelayVar(st.Trial) != 26 { // 105 / 4, rounded
		t.Errorf("the search reads a delay variation of %d ms", DelayVar(st.Trial))
	}

	st, _ = r.Status(t0.Add(ms(250)))
	if st.Trial != (protocol.UDPSTPCounts{DelayVarMin: protocol.UDPSTPNoDelay}) || st.DelayMinUpd || DelayVar(st.Trial) != protocol.UDPSTPNoDelay {
		t.Errorf("an empty trial interval reports %+v", st.Trial)
	}
}

// A round trip runs from a Status PDU's send time to the first Load PDU that
// echoes it, less the time the sender held it.
func TestReceiverRoundTrip(t *testing.T) {
	r := NewReceiver(Defaults)
	r.Load(load(1, 0), t0.Add(ms(5)))
	st, _ := r.Status(t0.Add(ms(50)))
	if st.RTTMin != protocol.UDPSTPNoDelay || st.RTTVarSample != protocol.UDPSTPNoDelay {
		t.Fatalf("round trip before any echo: %d %d", st.RTTMin, st.RTTVarSample)
	}
	echo := func(seq uint32, status time.Duration, held uint16, at time.Duration) {
		h := load(seq, at-ms(5))
		h.StatusTime, h.HeldMs = protocol.UDPSTPTimeOf(t0.Add(status)), held
		r.Load(h, t0.Add(at))
	}
	echo(2, ms(50), 10, ms(85))  // 35 ms, 10 of them held: 25
	echo(3, ms(50), 30, ms(105)) // the same Status PDU again: no new sample
	st, _ = r.Status(t0.Add(ms(110)))
	if st.RTTMin != 25 || st.RTTVarSample != 0 || !st.DelayMinUpd {
		t.Errorf("first round trip: min %d, sample %d", st.RTTMin, st.RTTVarSample)
	}
	echo(4, ms(110), 0, ms(150)) // 40 ms
	st, _ = r.Status(t0.Add(ms(160)))
	if st.RTTMin != 25 || st.RTTVarSample != 15 {
		t.Errorf("second round trip: min %d, sample %d", st.RTTMin, st.RTTVarSample)
	}
	echo(5, ms(160), 21, ms(180)) // held a millisecond longer than it took: rounding
	st, _ = r.Status(t0.Add(ms(210)))
	if st.RTTMin != 0 || st.RTTVarSample != 0 {
		t.Errorf("round trip within rounding: min %d, sample %d", st.RTTMin, st.RTTVarSample)
	}
}

func TestReceiverSubIntervals(t *testing.T) {
	r := NewReceiver(Defaults)
	if _, ok := r.Status(t0); ok {
		t.Fatal("feedback before any Load PDU")
	}
	seq := uint32(0)
	// 100 datagrams in each 50 ms trial interval for 2.1 s, one in ten lost in the
	// second second.
	for trial := range 42 {
		start := ms(50 * trial)
		for i := range 100 {
			seq++
			if trial >= 21 && trial < 41 && i%10 == 0 {
				continue
			}
			r.Load(load(seq, start), t0.Add(start+ms(3)))
		}
		st, ok := r.Status(t0.Add(start + ms(50)))
		if !ok || st.Seq != uint32(trial+1) {
			t.Fatalf("trial interval %d: feedback %v numbered %d", trial, ok, st.Seq)
		}
		// Sub-intervals run from the first feedback, 20 trial intervals each; the
		// feedback that ends one still carries the one before.
		wantSub := uint32(max(trial-1, 0) / 20)
		if st.SubIntSeq != wantSub {
			t.Fatalf("trial interval %d carries sub-interval %d, want %d", trial, st.SubIntSeq, wantSub)
		}
	}
	subs := r.SubIntervals()
	if len(subs) != 2 {
		t.Fatalf("%d sub-intervals completed, want 2", len(subs))
	}
	if s := subs[0]; s.Datagrams != 2000 || s.Bytes != 2000*1222 || s.Micros != 1_000_000 || s.AccumMs != 1000 || s.Counts.Lost != 0 {
		t.Errorf("first sub-interval: %+v", s)
	}
	if s := subs[1]; s.Datagrams != 1800 || s.Counts.Lost != 200 || s.AccumMs != 2000 || s.Counts.DelayVarCount != 1800 {
		t.Errorf("second sub-interval: %+v", s)
	}
	if got := r.LastLoad(); !got.Equal(t0.Add(ms(2053))) {
		t.Errorf("last Load PDU at %v", got.Sub(t0))
	}
}

// The wall clock is set back 47 ms in the middle of a test. The times PDUs carry
// follow the clock that only goes forward, so the least delay seen stays the true
// one and later PDUs read no higher for the step.
func TestStampsDoNotStep(t *testing.T) {
	start := clock.Now()
	wall := func(t time.Time) time.Time { return time.Unix(0, t.UnixNano()) } // the wall reading alone
	later := start.Add(3 * time.Second)                                       // carries the forward-only reading
	stepped := wall(later).Add(-47 * time.Millisecond)                        // what a stepped wall clock would show
	if d := stamp(later).Sub(stamp(start)); d != 3*time.Second {
		t.Fatalf("three seconds on read %v", d)
	}
	if d := protocol.UDPSTPTimeOf(stepped).Sub(protocol.UDPSTPTimeOf(wall(start))); d == 3*time.Second {
		t.Fatal("the stepped wall clock reads as if it had not stepped")
	}
	r := NewReceiver(Defaults)
	for i := range 100 {
		sent := start.Add(time.Duration(i) * 10 * time.Millisecond)
		h := protocol.UDPSTPLoad{Seq: uint32(i + 1), Size: 1222, Time: stamp(sent)}
		r.Load(h, sent.Add(20*time.Millisecond))
	}
	st, _ := r.Status(start.Add(time.Second))
	if st.Trial.DelayVarMax != 0 || st.Trial.DelayVarCount != 99 {
		t.Errorf("a steady 20 ms of delay reads as variation up to %d ms over %d PDUs", st.Trial.DelayVarMax, st.Trial.DelayVarCount)
	}
}
