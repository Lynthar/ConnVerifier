package netx

import "testing"

func TestKernelAtLeast(t *testing.T) {
	for release, want := range map[string]bool{
		"4.19.0": true, "4.18.20": false, "5.15.0-91-generic": true, "6.1.0-rc3": true,
		"4.19-rc1": true, "3.10.0-1160.el7.x86_64": false, "10.0": true, "": false, "x.y": false,
	} {
		if got := kernelAtLeast(release, 4, 19); got != want {
			t.Errorf("kernelAtLeast(%q, 4, 19) = %v, want %v", release, got, want)
		}
	}
}
