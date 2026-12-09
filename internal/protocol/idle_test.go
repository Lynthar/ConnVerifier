package protocol

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestDecodeFullIdleResponse(t *testing.T) {
	full := IdleResponse{Client: "[2001:db8::1]:65535"}
	for i := range MaxIdleTCP {
		full.TCP = append(full.TCP, TCPIdle{Seq: ^uint64(0) - uint64(i), IdleMs: 3600000,
			ProbeSentMs: 1765000000000, Outcome: IdleAcked})
	}
	for i := range MaxIdleUDP {
		full.UDP = append(full.UDP, UDPIdle{Seq: ^uint32(0) - uint32(i), IdleMs: 3600000,
			Requests: 4, ProbesSent: 3, FirstSentMs: 1765000000000, LastSentMs: 1765000002000})
	}
	wire, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	var got IdleResponse
	if err := DecodeJSONUpTo(bytes.NewReader(wire), &got, MaxIdleBody); err != nil {
		t.Fatal(err)
	}
	if got.Client != full.Client || !slices.Equal(got.TCP, full.TCP) || !slices.Equal(got.UDP, full.UDP) {
		t.Fatal("incomplete idle response")
	}
	if err := DecodeJSONUpTo(strings.NewReader("{}"+strings.Repeat(" ", MaxIdleBody)), &got, MaxIdleBody); err == nil {
		t.Fatal("oversized idle response accepted")
	}
}

func FuzzDecodeIdleResponse(f *testing.F) {
	f.Add(`{"client":"192.0.2.1:1234","tcp":[{"seq":1,"idle_ms":1000,"probe_sent_ms":0,"outcome":"pending"}],"udp":[]}`)
	f.Fuzz(func(t *testing.T, body string) {
		var r IdleResponse
		if err := DecodeJSONUpTo(strings.NewReader(body), &r, MaxIdleBody); err != nil {
			return
		}
		wire, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var got IdleResponse
		if err := json.Unmarshal(wire, &got); err != nil || got.Validate() != nil ||
			r.Client != got.Client || !slices.Equal(r.TCP, got.TCP) || !slices.Equal(r.UDP, got.UDP) {
			t.Fatalf("round trip: %s: %v", wire, err)
		}
	})
}
