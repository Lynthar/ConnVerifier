//go:build linux || darwin

package netenv

import "testing"

func TestUDPDropsReads(t *testing.T) {
	if _, ok := UDPDrops(); !ok {
		t.Error("this host's UDP receive drops cannot be read")
	}
}
