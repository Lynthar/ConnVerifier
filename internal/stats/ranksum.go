package stats

import (
	"math"
	"slices"
	"sort"
)

// exactRankSum is the most pooled values RankSum enumerates exactly; the counts
// it keeps stay below 2^53, so they are exact in a float64.
const exactRankSum = 50

// RankSum returns the two-sided p-value of the Mann–Whitney rank-sum test that a
// and b come from the same distribution. Tied values share their mean rank. Up to
// 50 values in all the p-value is exact, over every way of splitting the pooled
// ranks; beyond that it is the normal approximation with the tie correction and a
// continuity correction of half a rank. Both samples must hold a value.
func RankSum(a, b []float64) float64 {
	n1, n := len(a), len(a)+len(b)
	type obs struct {
		v     float64
		first bool
	}
	pooled := make([]obs, 0, n)
	for _, v := range a {
		pooled = append(pooled, obs{v, true})
	}
	for _, v := range b {
		pooled = append(pooled, obs{v, false})
	}
	sort.SliceStable(pooled, func(i, j int) bool { return pooled[i].v < pooled[j].v })

	// Ranks are doubled so that a tie's mean rank stays a whole number.
	ranks := make([]int, n)
	var w, total int
	var tieTerm float64 // Σ (t³ − t) over groups of t tied values
	for i := 0; i < n; {
		j := i
		for j+1 < n && pooled[j+1].v == pooled[i].v {
			j++
		}
		for k := i; k <= j; k++ {
			ranks[k] = i + j + 2
			if pooled[k].first {
				w += ranks[k]
			}
		}
		t := float64(j - i + 1)
		tieTerm += t*t*t - t
		i = j + 1
	}
	for _, r := range ranks {
		total += r
	}
	mean := float64(n1) * float64(n+1) // of w, in doubled ranks
	dev := math.Abs(float64(w) - mean)
	if n <= exactRankSum {
		return exactRankSumP(ranks, n1, total, mean, dev)
	}
	return normalRankSumP(n1, n, tieTerm, dev)
}

// normalRankSumP is the normal approximation of the p-value, in doubled ranks.
func normalRankSumP(n1, n int, tieTerm, dev float64) float64 {
	variance := 4 * float64(n1) * float64(n-n1) / 12 * (float64(n+1) - tieTerm/(float64(n)*float64(n-1)))
	if variance <= 0 {
		return 1
	}
	z := max(dev-1, 0) / math.Sqrt(variance)
	return min(1, math.Erfc(z/math.Sqrt2))
}

// exactRankSumP counts, for every sum, the ways to pick n1 of the ranks, and
// returns the share of picks whose sum lies at least dev from the mean.
func exactRankSumP(ranks []int, n1, total int, mean, dev float64) float64 {
	ways := make([][]float64, n1+1) // ways[k][s]: k ranks summing to s
	for k := range ways {
		ways[k] = make([]float64, total+1)
	}
	ways[0][0] = 1
	for i, r := range ranks {
		for k := min(i+1, n1); k >= 1; k-- {
			for s := total - r; s >= 0; s-- {
				ways[k][s+r] += ways[k-1][s]
			}
		}
	}
	var all, extreme float64
	for s, c := range ways[n1] {
		all += c
		if math.Abs(float64(s)-mean) >= dev {
			extreme += c
		}
	}
	return min(1, extreme/all)
}

// MinRankSum is the smallest two-sided p-value RankSum can return for samples of
// n1 and n2 values with no ties: both samples entirely apart.
func MinRankSum(n1, n2 int) float64 {
	splits := 1.0 // the number of ways to pick n1 of n1 + n2 values
	for i := 1; i <= n1; i++ {
		splits = splits * float64(n2+i) / float64(i)
	}
	return min(1, 2/splits)
}

// Holm returns Holm's adjusted p-values, in the order of ps: compared with α, they
// keep the chance of any false difference among them at α or below.
func Holm(ps []float64) []float64 {
	order := make([]int, len(ps))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(i, j int) int {
		switch {
		case ps[i] < ps[j]:
			return -1
		case ps[i] > ps[j]:
			return 1
		}
		return 0
	})
	adjusted := make([]float64, len(ps))
	running := 0.0
	for rank, i := range order {
		running = max(running, min(1, float64(len(ps)-rank)*ps[i]))
		adjusted[i] = running
	}
	return adjusted
}
