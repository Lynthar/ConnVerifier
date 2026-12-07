package extern

import (
	"math"
	"strconv"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

// A missing measurement stays nil. A present one must be a finite, nonnegative JSON number.
type measurement float64

func (n *measurement) UnmarshalJSON(b []byte) error {
	v, err := strconv.ParseFloat(string(b), 64)
	if err != nil || v < 0 {
		return errResult
	}
	*n = measurement(v)
	return nil
}

func (n *measurement) record(c *result.Check, id, unit string) {
	if n != nil {
		c.Metrics = append(c.Metrics, result.Metric{ID: id, Unit: unit, Value: (*float64)(n)})
	}
}

func (n *measurement) rate(c *result.Check, id string, unitsPerMbit float64) {
	if n != nil {
		mbps := float64(*n) / unitsPerMbit
		v := math.Round(mbps*1e4) / 1e4
		c.Metrics = append(c.Metrics, result.Metric{ID: id, Unit: result.UnitMbps, Value: &v})
	}
}
