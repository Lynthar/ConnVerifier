//go:build linux || darwin

package netenv

import "testing"

func TestHostFactsKnownOnUnix(t *testing.T) {
	if n, ok := FDLimit(); !ok || n == 0 {
		t.Errorf("FDLimit = %d, %v; want a positive known limit", n, ok)
	}
	if first, last, ok := EphemeralRange(); !ok || first < 1 || last < first || last > 65535 {
		t.Errorf("EphemeralRange = %d..%d, %v; want a range within 1..65535", first, last, ok)
	}
}
