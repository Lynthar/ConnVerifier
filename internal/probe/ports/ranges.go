package ports

import (
	"strconv"
	"strings"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
)

// portSet is a set of ports 0–65535.
type portSet [65536 / 64]uint64

func (s *portSet) add(p uint16)      { s[p/64] |= 1 << (p % 64) }
func (s *portSet) has(p uint16) bool { return s[p/64]&(1<<(p%64)) != 0 }
func (s *portSet) addRange(lo, hi int) {
	for p := lo; p <= hi; p++ {
		s.add(uint16(p))
	}
}
func (s *portSet) addRanges(rs [][2]int) {
	for _, r := range rs {
		s.addRange(r[0], r[1])
	}
}

// parsePorts reads -ports, "1-1024,3074"; empty means every port 1–65535.
func parsePorts(spec string) (portSet, error) {
	var s portSet
	if strings.TrimSpace(spec) == "" {
		s.addRange(1, 65535)
		return s, nil
	}
	for item := range strings.SplitSeq(spec, ",") {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(item, "-")
		a, err1 := strconv.Atoi(strings.TrimSpace(lo))
		b, err2 := a, error(nil)
		if isRange {
			b, err2 = strconv.Atoi(strings.TrimSpace(hi))
		}
		if err1 != nil || err2 != nil || a < 1 || b < a || b > 65535 {
			return s, i18n.Errorf("config.ports.range", map[string]any{"value": strconv.Quote(item)})
		}
		s.addRange(a, b)
	}
	return s, nil
}

// ranges lists the ports of ps, which must be sorted, as closed ranges.
func ranges(ps []uint16) [][2]int {
	var out [][2]int
	for _, p := range ps {
		if n := len(out); n > 0 && out[n-1][1] == int(p)-1 {
			out[n-1][1] = int(p)
			continue
		}
		out = append(out, [2]int{int(p), int(p)})
	}
	return out
}
