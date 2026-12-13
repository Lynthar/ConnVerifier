package stats

import (
	"math"
	"math/rand/v2"
	"testing"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-12 }

func TestRankSumExact(t *testing.T) {
	for _, tc := range []struct {
		name string
		a, b []float64
		want float64
	}{
		{"five against five, apart", []float64{1, 2, 3, 4, 5}, []float64{6, 7, 8, 9, 10}, 2.0 / 252},
		{"four against four, apart, the other way", []float64{40, 30, 20, 10}, []float64{1, 2, 3, 4}, 2.0 / 70},
		{"one value out of place", []float64{1, 2, 3, 5}, []float64{4, 6, 7, 8}, 4.0 / 70},
		{"all the same", []float64{3, 3, 3}, []float64{3, 3, 3, 3}, 1},
		{"interleaved", []float64{1, 3, 5, 7}, []float64{2, 4, 6, 8}, 48.0 / 70}, // rank sum 16 of a mean 18
	} {
		if got := RankSum(tc.a, tc.b); !near(got, tc.want) {
			t.Errorf("%s: p = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// bruteRankSum splits the pooled values every possible way and counts the splits
// whose rank sum lies as far from its mean as the observed one.
func bruteRankSum(a, b []float64) float64 {
	pooled := append(append([]float64{}, a...), b...)
	n := len(pooled)
	rank := func(v float64) float64 { // mean rank, 1-based
		below, equal := 0, 0
		for _, x := range pooled {
			if x < v {
				below++
			} else if x == v {
				equal++
			}
		}
		return float64(below) + float64(equal+1)/2
	}
	var observed float64
	for _, v := range a {
		observed += rank(v)
	}
	mean := float64(len(a)) * float64(n+1) / 2
	var all, extreme int
	for mask := 0; mask < 1<<n; mask++ {
		if bitsSet(mask) != len(a) {
			continue
		}
		var s float64
		for i := range n {
			if mask&(1<<i) != 0 {
				s += rank(pooled[i])
			}
		}
		all++
		if math.Abs(s-mean) >= math.Abs(observed-mean)-1e-9 {
			extreme++
		}
	}
	return float64(extreme) / float64(all)
}

func bitsSet(x int) int {
	n := 0
	for ; x != 0; x &= x - 1 {
		n++
	}
	return n
}

func TestRankSumMatchesEveryPossibleSplit(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 200 {
		n1, n2 := 1+r.IntN(6), 1+r.IntN(6)
		a, b := make([]float64, n1), make([]float64, n2)
		for i := range a {
			a[i] = float64(r.IntN(5)) // few distinct values: plenty of ties
		}
		for i := range b {
			b[i] = float64(r.IntN(5) + r.IntN(2))
		}
		if got, want := RankSum(a, b), bruteRankSum(a, b); math.Abs(got-want) > 1e-9 {
			t.Fatalf("RankSum(%v, %v) = %v, every split gives %v", a, b, got, want)
		}
	}
}

func TestRankSumApproximationNearTheExactValue(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 50 {
		a, b := make([]float64, 20), make([]float64, 22)
		for i := range a {
			a[i] = r.NormFloat64()
		}
		for i := range b {
			b[i] = r.NormFloat64() + 0.5
		}
		exact := RankSum(a, b)
		// The same data through the approximation used past 50 values.
		pooled := append(append([]float64{}, a...), b...)
		var w float64
		for _, v := range a {
			for _, x := range pooled {
				if x < v {
					w++
				}
			}
			w++
		}
		n := len(pooled)
		approx := normalRankSumP(len(a), n, 0, math.Abs(2*w-float64(len(a))*float64(n+1)))
		if math.Abs(exact-approx) > 0.01 {
			t.Errorf("exact %v, approximation %v", exact, approx)
		}
	}
}

func TestRankSumLargeSamples(t *testing.T) {
	var lo, hi, odd, even []float64
	for i := range 40 {
		lo = append(lo, float64(i))
		hi = append(hi, float64(i+40))
		odd = append(odd, float64(2*i+1))
		even = append(even, float64(2*i))
	}
	if p := RankSum(lo, hi); p > 1e-10 {
		t.Errorf("40 against 40 apart: p = %v", p)
	}
	if p := RankSum(odd, even); p < 0.8 {
		t.Errorf("40 against 40 interleaved: p = %v", p)
	}
	if p := RankSum(make([]float64, 30), make([]float64, 30)); p != 1 {
		t.Errorf("all tied: p = %v", p)
	}
}

func TestMinRankSum(t *testing.T) {
	for _, tc := range []struct {
		n1, n2 int
		want   float64
	}{{5, 5, 2.0 / 252}, {4, 4, 2.0 / 70}, {3, 3, 0.1}, {1, 1, 1}, {5, 6, 2.0 / 462}} {
		if got := MinRankSum(tc.n1, tc.n2); !near(got, tc.want) {
			t.Errorf("MinRankSum(%d, %d) = %v, want %v", tc.n1, tc.n2, got, tc.want)
		}
		a, b := make([]float64, tc.n1), make([]float64, tc.n2)
		for i := range a {
			a[i] = float64(i)
		}
		for i := range b {
			b[i] = float64(100 + i)
		}
		if got := RankSum(a, b); !near(got, tc.want) {
			t.Errorf("RankSum apart, %d and %d values = %v, want %v", tc.n1, tc.n2, got, tc.want)
		}
	}
}

func TestHolm(t *testing.T) {
	got := Holm([]float64{0.01, 0.04, 0.03})
	want := []float64{0.03, 0.06, 0.06}
	for i := range want {
		if !near(got[i], want[i]) {
			t.Fatalf("Holm = %v, want %v", got, want)
		}
	}
	if got := Holm([]float64{0.5, 0.9}); got[0] != 1 || got[1] != 1 {
		t.Errorf("Holm caps at 1: %v", got)
	}
	if got := Holm(nil); len(got) != 0 {
		t.Errorf("Holm(nil) = %v", got)
	}
}
