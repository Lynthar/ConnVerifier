package netenv

import (
	"net"
	"testing"
)

func TestLinkWindows(t *testing.T) {
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 {
			continue
		}
		if _, ok := Link(ifi.Name); !ok {
			t.Errorf("the counters of %q, which is up, did not read", ifi.Name)
		}
		read++
	}
	if read == 0 {
		t.Fatal("no interface is up")
	}
	if _, ok := Link("nosuch0"); ok {
		t.Fatal("a missing interface read as known")
	}
}
