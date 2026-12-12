package nat

import (
	"context"
	"errors"
	"testing"
)

// fakePath carries a probe when it is no larger than mtu, unless drop says the
// n-th probe sent is lost.
type fakePath struct {
	mtu  int
	n    int
	drop func(n, size int) bool
	sent []int
}

func (p *fakePath) probe(_ context.Context, size int) (bool, error) {
	p.n++
	p.sent = append(p.sent, size)
	if p.drop != nil && p.drop(p.n, size) {
		return false, nil
	}
	return size <= p.mtu, nil
}

func TestFindPMTU(t *testing.T) {
	for _, tt := range []struct {
		name string
		path fakePath
		want search
		ok   bool
	}{
		{"full size", fakePath{mtu: 1500}, search{Lo: 1500}, true},
		{"PPPoE", fakePath{mtu: 1492}, search{Lo: 1492, Hi: 1493}, true},
		{"below the base", fakePath{mtu: 1006}, search{Lo: 1006, Hi: 1007}, true},
		{"nothing gets through", fakePath{mtu: 10}, search{}, false},
		{"random loss of a few probes", fakePath{mtu: 1400, drop: func(n, _ int) bool { return n%4 == 0 }}, search{Lo: 1400, Hi: 1401}, true},
		{"a known-good size lost three times once", fakePath{mtu: 1400, drop: func(n, _ int) bool { return n >= 10 && n <= 12 }},
			search{Lo: 1400, Hi: 1401, Retries: 1}, true},
		{"the path goes away midway", fakePath{mtu: 1400, drop: func(n, _ int) bool { return n > 12 }},
			search{Lo: 1387, Hi: 1425, Stopped: true, Retries: maxRetries}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := findPMTU(t.Context(), tt.path.probe, 92, 1500)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("findPMTU = %+v, %v; want %+v, %v (sent %v)", got, ok, tt.want, tt.ok, tt.path.sent)
			}
		})
	}
}

func TestFindPMTUStopsOnAnError(t *testing.T) {
	budget := 5
	probe := func(_ context.Context, size int) (bool, error) {
		if budget--; budget < 0 {
			return false, errors.New("budget spent")
		}
		return size <= 1400, nil
	}
	got, ok := findPMTU(t.Context(), probe, 92, 1500)
	if !ok || !got.Stopped || got.Lo != 1200 || got.Hi != 1500 {
		t.Fatalf("findPMTU = %+v, %v", got, ok)
	}
}
