package protocol

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The vectors are OpenSSL's KBKDF in counter mode over HMAC-SHA-256 with the salt
// "UDPSTP" and the time as info, the derivation RFC 9946 shows.
func TestDeriveUDPSTPKeys(t *testing.T) {
	for _, tc := range []struct {
		key  string
		time uint32
		want string
	}{
		{"testkey123", 1700000000, "BC6E1753C5650B370EDF057855624B3B0858EFFC1D23887B377AF30862F5909A" +
			"95B740E60A1BCDC2EFCC6695974A0C9783155270F8DF5475F6CDB76C8E4DE07A"},
		{"a-64-char-key-0123456789abcdef0123456789abcdef0123456789abcdef01", 4294967295,
			"AC246F0967E47D75BF944E7E997266FC35D58DDDC1D0F21C7B9E871461679101" +
				"4E94E6174993491042CB94FFE57D9CB88BD52098581DC8815B5AC54FA719B7DA"},
	} {
		keys := DeriveUDPSTPKeys([]byte(tc.key), tc.time)
		if got := append(bytes.Clone(keys.Client), keys.Server...); !bytes.Equal(got, unhex(t, tc.want)) {
			t.Errorf("key %q time %d: derived %X", tc.key, tc.time, got)
		}
	}
}

// PDUs the reference implementation (OB-UDPST 9.1.1) exchanged over loopback with
// the key "testkey123": a downstream test, then the activation of an upstream one.
const (
	refKey          = "testkey123"
	refSetupTime    = 0x6b14cb6c
	refSetupRequest = "ace100140001202101000000000000016b14cb6c2cbaec8fc299acd48652ef05092d17ca9a904a17d916eda604d8fa2bd850007b00000000"
	refSetupReply   = "ace100140001202102010000b53100016b14cb6c8dea161b475ef153e8dd692f2507413c42d8189598639cae8b769e6811caf85000000000"
	refNull         = "dead0014010000016b14cb6c8c8f2d6f15599f312d108e78a8d2c9943985538a2a97cb16d65c6ad9946a4c4a00000000"
	refActivation   = "ace200140200001e005a0032000500000014010a0003000a01000000000000000000000000000000000000000000000000000000000000" +
		"0003e80000000000016b14cb6c3351824c3926aca762a88d22ac94ff92a9f75775b31aa8f24ecaa523be42125900000000"
	refActivated = "ace200140201001e005a0032000500000014010a0003000a01000000000000000000000000000000000000000000000000000000000000" +
		"0003e80000000000016b14cb6c2777559cfe71fd7031d61077e4ad444395b3b4ba26b68f6adfa11b034d112bc500000000"
	refLoad   = "beef00000000177004c600006b14cb6f223aba1b6b14cb6f2402d556001e0000"
	refStatus = "feed00000000002e0000000000000000000000000000000000000000000000000000000000000002000007dc0000000000258428000f47b1" +
		"000000000000000000000000000000000000000000000000000007dc0000000000000001000007d2000000000000000000000000000000000000" +
		"00000000000000000000000000660000000000000000000000000000c3cb000000660001e6e46b14cb6e311545390000000100000000000000" +
		"000000000000000000000000000000000000000000000000000000000000000000"

	refUpSetupTime = 0x6b14cb72
	refUpActivated = "ace200140101001e005a0032000500000014010a0003000a01000000000000000000000000000000000003e8000004c60000000200000000" +
		"03e80000000000016b14cb72c24337cbc9998ac997b0ef196000db654b76377534bb09d9364237c12ca9b35300000000"
)

func TestUDPSTPReferencePDUs(t *testing.T) {
	keys := DeriveUDPSTPKeys([]byte(refKey), refSetupTime)
	auth := UDPSTPAuth{Mode: UDPSTPAuthControl, UnixTime: refSetupTime}

	raw := unhex(t, refSetupRequest)
	if a, ok := UDPSTPSetupAuth(raw); !ok || a != auth {
		t.Fatalf("setup request's header before verification: %+v %v", a, ok)
	}
	setup, err := ParseUDPSTPSetup(raw, keys.Client)
	want := UDPSTPSetup{Version: UDPSTPVersion, McCount: 1, McIdent: 0x2021, Auth: auth}
	if err != nil || setup != want {
		t.Fatalf("setup request: %+v %v", setup, err)
	}
	if b := setup.Marshal(keys.Client); !bytes.Equal(b[:], raw) {
		t.Errorf("setup request marshals to %x", b)
	}
	if _, err := ParseUDPSTPSetup(raw, keys.Server); err == nil {
		t.Error("a request verified under the server's key")
	}

	raw = unhex(t, refSetupReply)
	setup, err = ParseUDPSTPSetup(raw, keys.Server)
	want.Response, want.Result, want.TestPort = true, UDPSTPSetupOK, 46385
	if err != nil || setup != want {
		t.Fatalf("setup response: %+v %v", setup, err)
	}
	if b := setup.Marshal(keys.Server); !bytes.Equal(b[:], raw) {
		t.Errorf("setup response marshals to %x", b)
	}

	raw = unhex(t, refNull)
	null, err := ParseUDPSTPNull(raw, keys.Server)
	if err != nil || null.Auth != auth {
		t.Fatalf("null request: %+v %v", null, err)
	}
	if b := null.Marshal(keys.Server); !bytes.Equal(b[:], raw) {
		t.Errorf("null request marshals to %x", b)
	}

	raw = unhex(t, refActivation)
	act, err := ParseUDPSTPActivation(raw, keys.Client)
	wantAct := UDPSTPActivation{
		Command: UDPSTPDownstream, LowThresh: 30, UpperThresh: 90, TrialInt: 50, TestIntTime: 5, Index: 20,
		UseOneWayDelay: true, HighSpeedDelta: 10, SlowAdjThresh: 3, SeqErrThresh: 10, IgnoreOooDup: true,
		Algorithm: UDPSTPAlgorithmB, SubIntPeriod: 1000, Auth: auth,
	}
	if err != nil || act != wantAct {
		t.Fatalf("activation request: %+v %v", act, err)
	}
	if b := act.Marshal(keys.Client); !bytes.Equal(b[:], raw) {
		t.Errorf("activation request marshals to %x", b)
	}

	raw = unhex(t, refActivated)
	act, err = ParseUDPSTPActivation(raw, keys.Server)
	wantAct.Result = UDPSTPActivationOK
	if err != nil || act != wantAct {
		t.Fatalf("activation response: %+v %v", act, err)
	}
	if b := act.Marshal(keys.Server); !bytes.Equal(b[:], raw) {
		t.Errorf("activation response marshals to %x", b)
	}

	// An upstream response carries the row the client starts at: 2 datagrams of
	// 1222 bytes a millisecond, 20 Mbit/s of IPv4.
	up := DeriveUDPSTPKeys([]byte(refKey), refUpSetupTime)
	act, err = ParseUDPSTPActivation(unhex(t, refUpActivated), up.Server)
	if rate := (UDPSTPRate{Interval2: 1000, Payload2: 1222, Burst2: 2}); err != nil || act.Command != UDPSTPUpstream || act.Rate != rate {
		t.Fatalf("upstream activation response: %+v %v", act, err)
	}

	raw = unhex(t, refLoad)
	load, err := ParseUDPSTPLoad(append(bytes.Clone(raw), make([]byte, 1190)...))
	wantLoad := UDPSTPLoad{
		Seq: 6000, Size: 1222, HeldMs: 30,
		StatusTime: UDPSTPTime{0x6b14cb6f, 0x223aba1b}, Time: UDPSTPTime{0x6b14cb6f, 0x2402d556},
	}
	if err != nil || load != wantLoad {
		t.Fatalf("load header: %+v %v", load, err)
	}
	b := make([]byte, UDPSTPLoadLen)
	if load.Put(b); !bytes.Equal(b, raw) {
		t.Errorf("load header is written as %x", b)
	}

	raw = unhex(t, refStatus)
	status, err := ParseUDPSTPStatus(raw, nil)
	wantStatus := UDPSTPStatus{
		Seq: 46, SubIntSeq: 2,
		SubInt: UDPSTPSubInterval{
			Datagrams: 2012, Bytes: 2012 * 1222, Micros: 1001393,
			Counts: UDPSTPCounts{DelayVarCount: 2012}, RTTVarMax: 1, AccumMs: 2002,
		},
		Trial:       UDPSTPCounts{DelayVarCount: 102},
		TrialMicros: 50123, TrialDatagram: 102, TrialBytes: 102 * 1222,
		Time: UDPSTPTime{0x6b14cb6e, 0x31154539}, Auth: UDPSTPAuth{Mode: UDPSTPAuthControl},
	}
	if err != nil || status != wantStatus {
		t.Fatalf("status:\n got %+v\nwant %+v\n %v", status, wantStatus, err)
	}
	if b := status.Marshal(nil); !bytes.Equal(b[:], raw) {
		t.Errorf("status marshals to %x", b)
	}
}

func TestUDPSTPStatusAuthenticated(t *testing.T) {
	keys := DeriveUDPSTPKeys(UDPSTPKey(bytes.Repeat([]byte{3}, 32)), 1_800_000_000)
	p := UDPSTPStatus{
		Action: UDPSTPStop2, RxStopped: true, Seq: 7,
		Rate:      UDPSTPRate{100, 1222, 3, 1000, 1222, 4, 597},
		SubIntSeq: 3, SubInt: UDPSTPSubInterval{
			Datagrams: 9, Bytes: 1 << 40, Micros: 1_000_001,
			Counts: UDPSTPCounts{1, 2, 3, 4, 5, 6, 7}, RTTVarMin: 8, RTTVarMax: 9, AccumMs: 3000,
		},
		Trial: UDPSTPCounts{11, 12, 13, 14, 15, 16, 17}, ClockDeltaMin: -250,
		RTTMin: UDPSTPNoDelay, RTTVarSample: 21, DelayMinUpd: true,
		TrialMicros: 50_000, TrialDatagram: 22, TrialBytes: 23, Time: UDPSTPTime{24, 25},
		Auth: UDPSTPAuth{Mode: UDPSTPAuthStatus, UnixTime: 1_800_000_003, KeyID: 9},
	}
	b := p.Marshal(keys.Server)
	got, err := ParseUDPSTPStatus(b[:], keys.Server)
	if err != nil || got != p {
		t.Fatalf("status did not round trip:\n got %+v\nwant %+v\n %v", got, p, err)
	}
	if _, err := ParseUDPSTPStatus(b[:], keys.Client); err == nil {
		t.Error("a status verified under the other end's key")
	}
	for i := range b {
		c := b
		c[i] ^= 0x10
		if i == UDPSTPStatusLen-3 { // the reserved byte before the checksum is covered too
			c[i] = 1
		}
		if _, err := ParseUDPSTPStatus(c[:], keys.Server); err == nil && i < UDPSTPStatusLen-2 {
			t.Fatalf("byte %d changed and the status still verified", i)
		}
	}
}

// A control PDU is refused when any byte the digest covers changes, when it is
// shorter or longer, and under another key. The checksum is not covered.
func TestUDPSTPControlRejectsTampering(t *testing.T) {
	keys := DeriveUDPSTPKeys([]byte(refKey), refSetupTime)
	setup := unhex(t, refSetupRequest)
	act := unhex(t, refActivation)
	null := unhex(t, refNull)
	parse := map[string]func(b []byte) error{
		"setup":      func(b []byte) error { _, err := ParseUDPSTPSetup(b, keys.Client); return err },
		"activation": func(b []byte) error { _, err := ParseUDPSTPActivation(b, keys.Client); return err },
		"null":       func(b []byte) error { _, err := ParseUDPSTPNull(b, keys.Server); return err },
	}
	for name, good := range map[string][]byte{"setup": setup, "activation": act, "null": null} {
		for i := range len(good) - 2 {
			b := bytes.Clone(good)
			b[i] ^= 0x04
			if parse[name](b) == nil {
				t.Errorf("%s: byte %d changed and it still parsed", name, i)
			}
		}
		b := bytes.Clone(good)
		b[len(b)-1] = 0xff
		if err := parse[name](b); err != nil {
			t.Errorf("%s: a checksum made it unacceptable: %v", name, err)
		}
		if parse[name](good[:len(good)-1]) == nil || parse[name](append(bytes.Clone(good), 0)) == nil {
			t.Errorf("%s: a wrong length parsed", name)
		}
	}
	old := UDPSTPActivation{Command: UDPSTPUpstream}.Marshal(keys.Client)
	old[3] = 11
	udpstpSeal(old[:], UDPSTPAuth{Mode: UDPSTPAuthControl}, keys.Client)
	if _, err := ParseUDPSTPActivation(old[:], keys.Client); err == nil {
		t.Error("an activation of another protocol version parsed")
	}
}

func TestUDPSTPSetupDirectionAndVersion(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	p := UDPSTPSetup{
		Version: 11, Response: true, Result: UDPSTPSetupBadVersion, McIndex: 2, McCount: 3, McIdent: 4,
		Upstream: true, MaxMbps: 32767, TestPort: 7445, Modifier: UDPSTPTraditionalMTU,
		Auth: UDPSTPAuth{Mode: UDPSTPAuthStatus, UnixTime: 5, KeyID: 6},
	}
	b := p.Marshal(key)
	got, err := ParseUDPSTPSetup(b[:], key)
	if err != nil || got != p {
		t.Fatalf("setup did not round trip: %+v %v", got, err)
	}
	if _, ok := UDPSTPSetupAuth(b[:UDPSTPSetupLen-1]); ok {
		t.Error("a short PDU gave an authentication header")
	}
}

func TestUDPSTPLoadRejects(t *testing.T) {
	b := make([]byte, UDPSTPLoadLen)
	UDPSTPLoad{Action: UDPSTPStop2, RxStopped: true, Seq: 1, Size: 32, StatusLost: 2, HeldMs: 3}.Put(b)
	if p, err := ParseUDPSTPLoad(b); err != nil || !p.RxStopped || p.Action != UDPSTPStop2 || p.StatusLost != 2 {
		t.Fatalf("load header did not round trip: %+v %v", p, err)
	}
	if _, err := ParseUDPSTPLoad(b[:UDPSTPLoadLen-1]); err == nil {
		t.Error("a short load PDU parsed")
	}
	b[2] = UDPSTPStop2 + 1
	if _, err := ParseUDPSTPLoad(b); err == nil {
		t.Error("an unknown test action parsed")
	}
	b[2], b[0] = 0, 0xfe
	if _, err := ParseUDPSTPLoad(b); err == nil {
		t.Error("another PDU parsed as a load PDU")
	}
}

func TestUDPSTPTime(t *testing.T) {
	at := time.Unix(1_800_000_000, 250_000_000)
	a := UDPSTPTimeOf(at)
	if d := UDPSTPTimeOf(at.Add(1500 * time.Millisecond)).Sub(a); d != 1500*time.Millisecond {
		t.Errorf("1.5 s later reads %v", d)
	}
	if d := a.Sub(UDPSTPTimeOf(at.Add(time.Millisecond))); d != -time.Millisecond {
		t.Errorf("1 ms earlier reads %v", d)
	}
	if d := (UDPSTPTime{Sec: 1, Nsec: 5}).Sub(UDPSTPTime{Sec: 0xFFFFFFFF, Nsec: 0}); d != 2*time.Second+5 {
		t.Errorf("across the wrap reads %v", d)
	}
}

func FuzzParseUDPSTPSetup(f *testing.F) {
	key := DeriveUDPSTPKeys([]byte(refKey), refSetupTime).Client
	f.Add(unhex(f, refSetupRequest))
	f.Add(make([]byte, UDPSTPSetupLen))
	f.Fuzz(func(t *testing.T, b []byte) {
		UDPSTPSetupAuth(b)
		if p, err := ParseUDPSTPSetup(b, key); err == nil {
			if m := p.Marshal(key); !bytes.Equal(m[:UDPSTPSetupLen-2], b[:UDPSTPSetupLen-2]) && b[UDPSTPSetupLen-3] == 0 {
				t.Fatalf("a setup that parsed marshals differently: %x", m)
			}
		}
	})
}

func FuzzParseUDPSTPNull(f *testing.F) {
	key := DeriveUDPSTPKeys([]byte(refKey), refSetupTime).Server
	f.Add(unhex(f, refNull))
	f.Fuzz(func(t *testing.T, b []byte) { ParseUDPSTPNull(b, key) })
}

func FuzzParseUDPSTPActivation(f *testing.F) {
	key := DeriveUDPSTPKeys([]byte(refKey), refSetupTime).Client
	f.Add(unhex(f, refActivation))
	f.Fuzz(func(t *testing.T, b []byte) { ParseUDPSTPActivation(b, key) })
}

func FuzzParseUDPSTPLoad(f *testing.F) {
	f.Add(unhex(f, refLoad))
	f.Fuzz(func(t *testing.T, b []byte) {
		if p, err := ParseUDPSTPLoad(b); err == nil {
			out := make([]byte, UDPSTPLoadLen)
			p.Put(out)
			if p2, err := ParseUDPSTPLoad(out); err != nil || p2 != p {
				t.Fatalf("a load header that parsed does not round trip: %+v %+v %v", p, p2, err)
			}
		}
	})
}

func FuzzParseUDPSTPStatus(f *testing.F) {
	key := DeriveUDPSTPKeys([]byte(refKey), refSetupTime).Client
	f.Add(unhex(f, refStatus), false)
	f.Add(make([]byte, UDPSTPStatusLen), true)
	f.Fuzz(func(t *testing.T, b []byte, signed bool) {
		if signed {
			ParseUDPSTPStatus(b, key)
			return
		}
		if p, err := ParseUDPSTPStatus(b, nil); err == nil {
			m := p.Marshal(nil)
			if p2, err := ParseUDPSTPStatus(m[:], nil); err != nil || p2 != p {
				t.Fatalf("a status that parsed does not round trip: %+v %+v %v", p, p2, err)
			}
		}
	})
}
