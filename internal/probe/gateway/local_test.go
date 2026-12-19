package gateway

import (
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

// Rows follow the local-answer row of the ndt7, cloudflare and librespeed method
// documents' status rules.
func TestNoteLocalAnswer(t *testing.T) {
	ms := func(id string, v float64) result.Metric { return result.Metric{ID: id, Unit: result.UnitMs, Value: &v} }
	gw := func(family string, rtt float64) result.Check {
		return result.Check{ID: ID, Status: result.Pass, Path: result.Path{Family: family}, Metrics: []result.Metric{ms("rtt.min", rtt)}}
	}
	for _, tt := range []struct {
		name      string
		status    result.Status
		handshake float64
		gw        result.Check
		want      result.Status
		noted     bool
	}{
		{"a proxy on the router", result.Pass, 0.6, gw("ipv4", 0.3), result.Warn, true},
		{"over Wi-Fi", result.Pass, 1.9, gw("ipv4", 1.2), result.Warn, true},
		{"more than twice the gateway", result.Pass, 0.7, gw("ipv4", 0.3), result.Pass, false},
		{"over 2 ms", result.Pass, 2.5, gw("ipv4", 2.0), result.Pass, false},
		{"the other family's gateway", result.Pass, 0.6, gw("ipv6", 0.3), result.Pass, false},
		{"no round trip to the gateway", result.Pass, 0.6, result.Check{ID: ID, Status: result.Unsupported, Path: result.Path{Family: "ipv4"}}, result.Pass, false},
		{"already warned", result.Warn, 0.6, gw("ipv4", 0.3), result.Warn, true},
		{"no measurement", result.Error, 0.6, gw("ipv4", 0.3), result.Error, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := result.Check{ID: "ndt7", Status: tt.status, Path: result.Path{Family: "ipv4"}, Metrics: []result.Metric{ms("handshake.rtt.min", tt.handshake)}}
			NoteLocalAnswer(&c, tt.gw)
			noted := len(c.Inferences) == 1 && c.Inferences[0].Key == "ndt7.inference.local_answer"
			if c.Status != tt.want || noted != tt.noted {
				t.Fatalf("status %s, inferences %v", c.Status, c.Inferences)
			}
		})
	}
}
