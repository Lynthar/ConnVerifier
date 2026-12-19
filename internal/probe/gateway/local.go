package gateway

import "github.com/Lynthar/ConnVerifier/internal/result"

// localMs is the most a handshake that something on this network answered may take.
const localMs = 2.0

// NoteLocalAnswer warns on c, an open speed test's check (ndt7, cloudflare,
// librespeed), when its shortest TCP handshake took at most 2 ms and at most twice
// gw's shortest round trip: something on this network, such as a proxy on the
// router, answered the handshake in the server's place. gw is this run's gateway
// check on c's family; without a round trip to the gateway nothing is said.
func NoteLocalAnswer(c *result.Check, gw result.Check) {
	if (c.Status != result.Pass && c.Status != result.Warn) || gw.Path.Family != c.Path.Family {
		return
	}
	hs, ok1 := value(*c, "handshake.rtt.min")
	g, ok2 := value(gw, "rtt.min")
	if !ok1 || !ok2 || hs > localMs || hs > 2*g {
		return
	}
	c.Status = result.Warn
	c.Inferences = append(c.Inferences, result.Message{Key: c.ID + ".inference.local_answer",
		Basis: []string{"handshake.rtt.min"}, Params: map[string]any{"handshake_ms": hs, "gateway_ms": g}})
}

func value(c result.Check, id string) (float64, bool) {
	for _, m := range c.Metrics {
		if m.ID == id && m.Value != nil && !m.Insufficient {
			return *m.Value, true
		}
	}
	return 0, false
}
