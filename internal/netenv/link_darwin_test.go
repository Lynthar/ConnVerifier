package netenv

import (
	"encoding/binary"
	"testing"
)

func TestIfmib(t *testing.T) {
	b := make([]byte, 180)
	copy(b, "en0")
	binary.NativeEndian.PutUint64(b[ibytesAt:], 5<<32)
	binary.NativeEndian.PutUint64(b[obytesAt:], 6)
	if got, ok := ifmib(b, "en0"); !ok || got != (LinkCounts{Received: 5 << 32, Sent: 6}) {
		t.Fatalf("ifmib = %+v, %v", got, ok)
	}
	if _, ok := ifmib(b, "en1"); ok {
		t.Fatal("another interface's data was taken")
	}
	if _, ok := ifmib(b[:100], "en0"); ok {
		t.Fatal("a short answer yielded counters")
	}
	b[typeAt] = iftBridge
	if _, ok := ifmib(b, "en0"); ok {
		t.Fatal("a bridge's counters were taken")
	}
	if _, ok := Link("lo0"); !ok {
		t.Fatal("the loopback interface's counters did not read")
	}
	if _, ok := Link("nosuch0"); ok {
		t.Fatal("a missing interface read as known")
	}
}
