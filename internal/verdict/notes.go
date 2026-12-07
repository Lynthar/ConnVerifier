package verdict

import (
	"slices"

	"github.com/Lynthar/ConnVerifier/internal/probe/extern"
	"github.com/Lynthar/ConnVerifier/internal/probe/gateway"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/probe/udpload"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// apart is how far the TCP and the QUIC load's goodput must differ, as a factor
// either way, to be worth a reader's attention.
const apart = 2

// Notes are what a reader must know about the run as a whole to read its uses
// rightly: statements no single check holds, each naming the metrics behind it,
// including the server path each open download was judged on.
func Notes(checks []result.Check, uses []result.Use) []result.Message {
	var notes []result.Message
	if !slices.ContainsFunc(checks, func(c result.Check) bool { return !nonNodeServer(c.ID) && c.Path.Node != "" }) {
		key := "note.no_node"
		if slices.ContainsFunc(checks, func(c result.Check) bool { return nonNodeServer(c.ID) && measured(&c) }) {
			key = "note.no_node.open"
		}
		notes = append(notes, result.Message{Key: key})
	}
	for i := range checks {
		switch c := &checks[i]; {
		case !measured(c):
		case c.ID == load.TCPID:
			if m, ok := loadsApart(c, checks); ok {
				notes = append(notes, m)
			}
			if m, ok := udpApart(c, checks); ok {
				notes = append(notes, m)
			}
		case c.ID == gateway.ID:
			if m, ok := gatewayAlready(c, uses); ok {
				notes = append(notes, m)
			}
		}
	}
	lowerBound := slices.ContainsFunc(checks, func(c result.Check) bool {
		return measured(&c) && slices.ContainsFunc(c.Metrics, func(m result.Metric) bool { return m.AtLeast && m.Unit == result.UnitMbps })
	})
	if lowerBound {
		notes = append(notes, result.Message{Key: "note.lower_bound"})
	}
	if slices.ContainsFunc(uses, func(u result.Use) bool { return u.SourceClass == "" }) {
		notes = append(notes, result.Message{Key: "note.this_node"})
	}
	for _, u := range uses {
		if u.SourceClass == "" {
			continue
		}
		m := result.Message{Key: "note.open_download", Basis: []string{downloadGoodput},
			Params: map[string]any{"family": u.Family, "source_class": u.SourceClass}}
		notes = append(notes, m)
	}
	return notes
}

// nonNodeServer reports whether the path identifies an open or external tool's test server.
func nonNodeServer(id string) bool {
	return slices.Contains(openChecks, id) || id == extern.OoklaID || id == extern.Iperf3ID
}

// loadsApart notes a QUIC load on tcp's path whose goodput differs from tcp's by
// more than apart in a direction. The two use different congestion control, so the
// difference alone does not show UDP treated otherwise than TCP.
func loadsApart(tcp *result.Check, checks []result.Check) (result.Message, bool) {
	for i := range checks {
		q := &checks[i]
		if q.ID != load.QUICID || !measured(q) || hostOf(q.Path.Node) != hostOf(tcp.Path.Node) || q.Path.Family != tcp.Path.Family {
			continue
		}
		differ := false
		for _, id := range []string{"download.goodput", "upload.goodput"} {
			t, u := find(tcp, id), find(q, id)
			if t == nil || u == nil || t.Value == nil || u.Value == nil {
				return result.Message{}, false
			}
			// The smaller side must be exact: a lower bound may be a load cut short.
			differ = differ || (*u.Value*apart < *t.Value && !u.AtLeast) || (*u.Value > *t.Value*apart && !t.AtLeast)
		}
		if !differ {
			return result.Message{}, false
		}
		m := result.Message{Key: "note.loads_apart", Params: map[string]any{"family": tcp.Path.Family},
			Basis: []string{"download.goodput", "upload.goodput"}}
		if tcp.Node != nil && tcp.Node.TCPCongestion != "" {
			m.Key, m.Params["cc"] = "note.loads_apart.cc", tcp.Node.TCPCongestion
		}
		return m, true
	}
	return result.Message{}, false
}

// udpApart notes a UDP load on tcp's path whose capacity differs from tcp's
// goodput by more than apart in a direction, the smaller of the two being exact.
// Where the best second did not hold, what held is compared. The capacity counts
// IP and UDP headers and the goodput does not: a few percent, far inside the factor.
func udpApart(tcp *result.Check, checks []result.Check) (result.Message, bool) {
	for i := range checks {
		u := &checks[i]
		if u.ID != udpload.ID || !measured(u) || hostOf(u.Path.Node) != hostOf(tcp.Path.Node) || u.Path.Family != tcp.Path.Family {
			continue
		}
		var basis []string
		for _, dir := range []string{"download", "upload"} {
			t, c := find(tcp, dir+".goodput"), find(u, dir+".capacity")
			notHeld := slices.ContainsFunc(u.Inferences, func(m result.Message) bool {
				return m.Key == "udp_load.inference.not_held" && m.Params["phase"] == dir
			})
			if held := find(u, dir+".capacity.held"); notHeld && held != nil {
				c = held
			}
			if t == nil || c == nil || t.Value == nil || c.Value == nil {
				continue // a direction one of them did not measure hides nothing of the other
			}
			if (*c.Value*apart < *t.Value && !c.AtLeast) || (*c.Value > *t.Value*apart && !t.AtLeast) {
				basis = append(basis, t.ID, c.ID)
			}
		}
		if len(basis) > 0 {
			return result.Message{Key: "note.udp_apart", Params: map[string]any{"family": tcp.Path.Family}, Basis: basis}, true
		}
	}
	return result.Message{}, false
}

// gatewayAlready notes what the hop to the gateway alone shows past the good
// lines of its family's uses that an idle line did not meet.
func gatewayAlready(g *result.Check, uses []result.Use) (result.Message, bool) {
	loss, lossOver := past(g, "loss", uses, Loss)
	delay, delayOver := past(g, "pdv.p95", uses, ExcessDelay)
	m := result.Message{Params: map[string]any{"family": g.Path.Family}}
	switch {
	case lossOver && delayOver:
		m.Key, m.Basis = "note.gateway.both", []string{"loss", "pdv.p95"}
		m.Params["loss_pct"], m.Params["excess_ms"] = loss, delay
	case lossOver:
		m.Key, m.Basis = "note.gateway.loss", []string{"loss"}
		m.Params["loss_pct"] = loss
	case delayOver:
		m.Key, m.Basis = "note.gateway.delay", []string{"pdv.p95"}
		m.Params["excess_ms"] = delay
	default:
		return m, false
	}
	return m, true
}

// past reports g's metric and whether it is worse than the strictest good line of
// component among the idle conditions, on g's family, that did not pass.
func past(g *result.Check, metric string, uses []result.Use, component string) (float64, bool) {
	m := find(g, metric)
	if m == nil || m.Insufficient || m.Value == nil {
		return 0, false
	}
	over := false
	for _, u := range uses {
		if u.Family != g.Path.Family {
			continue
		}
		for _, c := range u.Conditions {
			if c.ID != Idle || c.Status == result.Pass {
				continue
			}
			for _, x := range c.Components {
				over = over || (x.ID == component && *m.Value > x.Good)
			}
		}
	}
	return *m.Value, over
}
