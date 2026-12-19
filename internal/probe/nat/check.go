package nat

import (
	"cmp"

	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// QUIC needs a path to carry 1200-byte UDP payloads (RFC 9000 §14).
const quicPayload = 1200

func failed(c *result.Check, key string, err error) {
	c.Status = result.Error
	c.Error = &result.Message{Key: key, Params: map[string]any{"error": err.Error()}}
}

func msg(key string, params map[string]any, basis ...string) result.Message {
	return result.Message{Key: key, Params: params, Basis: basis}
}

func bytesAt(id string, n int, atLeast bool) result.Metric {
	m := result.Bytes(id, uint64(n))
	m.AtLeast = atLeast
	return m
}

// finishPMTU records both directions and judges them. A direction whose search
// never got the smallest probe through has no value; up is the one every other
// check of the family also needs, so without it the check is INVALID.
func finishPMTU(c *result.Check, p *path, up, down direction, ifMTU int) {
	if ifMTU > 0 {
		c.Params["interface_mtu"] = ifMTU
		c.Metrics = append(c.Metrics, result.Bytes("mss.sent", uint64(p.mss(ifMTU))))
	}
	if p.grant.MSS > 0 {
		c.Metrics = append(c.Metrics, result.Bytes("mss.seen", uint64(p.grant.MSS)))
	}
	warn := false
	for _, d := range []struct {
		id, name string // name is the direction's scope, shown in the reader's language
		dir      direction
	}{{"pmtu.up", "to_node", up}, {"pmtu.down", "from_node", down}} {
		id := d.id
		if d.dir.blind {
			c.NotProven = append(c.NotProven, msg("pmtu.not_proven.no_df", map[string]any{"direction": d.name}))
			continue
		}
		if !d.dir.ok {
			c.NotProven = append(c.NotProven, msg("pmtu.not_proven.unanswered", map[string]any{"direction": d.name}))
			continue
		}
		s := d.dir.s
		atLeast := s.Stopped || (s.Hi == 0 && s.Lo == sizeTop)
		c.Metrics = append(c.Metrics, bytesAt(id, s.Lo, atLeast))
		if s.Retries > 0 {
			c.Metrics = append(c.Metrics, result.Count(id+".retries", uint64(s.Retries)))
		}
		if d.dir.visible {
			c.Metrics = append(c.Metrics, result.Count(id+".too_big", uint64(d.dir.tooBig)))
		}
		if d.dir.icmpMTU > 0 {
			c.Metrics = append(c.Metrics, result.Bytes(id+".icmp_mtu", uint64(d.dir.icmpMTU)))
		}
		if d.dir.fragmented > 0 {
			c.Metrics = append(c.Metrics, result.Count(id+".fragmented", uint64(d.dir.fragmented)))
		}
		switch {
		case s.Stopped && s.Retries >= maxRetries:
			c.Status = result.Invalid
			c.Warnings = append(c.Warnings, msg("pmtu.warning.unstable", map[string]any{"direction": d.name}, id+".retries"))
			continue
		case s.Stopped:
			c.NotProven = append(c.NotProven, msg("pmtu.not_proven.search", map[string]any{"direction": d.name, "size": s.Lo}, id))
		}
		lost := s.Hi != 0
		switch {
		case lost && d.dir.fragmented > 0:
			c.Inferences = append(c.Inferences, msg("pmtu.inference.fragmented", map[string]any{"direction": d.name}, id, id+".fragmented"))
		case lost && d.dir.visible && d.dir.tooBig == 0:
			warn = true
			c.Warnings = append(c.Warnings, msg("pmtu.warning.black_hole", map[string]any{"direction": d.name, "size": s.Hi}, id, id+".too_big"))
		case lost && !d.dir.visible:
			c.NotProven = append(c.NotProven, msg("pmtu.not_proven.icmp", map[string]any{"direction": d.name}, id))
		case lost:
			c.Inferences = append(c.Inferences, msg("pmtu.inference.notified", map[string]any{"direction": d.name}, id, id+".too_big"))
		}
		if !atLeast && s.Lo-p.ipOverhead() < quicPayload {
			warn = true
			c.Warnings = append(c.Warnings, msg("pmtu.warning.quic", map[string]any{"direction": d.name, "size": s.Lo, "need": quicPayload + p.ipOverhead()}, id))
		}
		if !atLeast && p.family == "ipv6" && s.Lo < 1280 {
			warn = true
			c.Warnings = append(c.Warnings, msg("pmtu.warning.ipv6_minimum", map[string]any{"direction": d.name, "size": s.Lo}, id))
		}
	}
	if p.grant.MSS > 0 && ifMTU > 0 && p.grant.MSS < p.mss(ifMTU) {
		c.Inferences = append(c.Inferences, msg("pmtu.inference.mss_clamped", map[string]any{"sent": p.mss(ifMTU), "seen": p.grant.MSS}, "mss.sent", "mss.seen"))
	}
	switch {
	case c.Status == result.Invalid:
	case !up.ok && !up.blind:
		c.Status = result.Invalid
		c.Warnings = append(c.Warnings, msg("pmtu.warning.unanswered", nil))
	case warn:
		c.Status = result.Warn
	default:
		c.Status = result.Pass
	}
}

// Words for one side of NAT behaviour.
const (
	same     = "same"
	varies   = "varies"
	unstable = "unstable"
	unknown  = "unknown"
)

// natClass is what the mapping and filtering tests showed.
type natClass struct {
	byPort, byAddr         string
	filterPort, filterAddr string // "open", "closed" or unknown
}

// classify reads the two mapping sockets: a side both answered and agreed on is
// same or varies, one they disagree on unstable, one without answers unknown.
func classify(seens []seen, filter [3]int, hasPort, hasAlt bool) natClass {
	side := func(via int) string {
		compared, varied := sideCounts(seens, via)
		switch {
		case compared == 0:
			return unknown
		case varied == 0:
			return same
		case varied == compared:
			return varies
		}
		return unstable
	}
	k := natClass{byPort: unknown, byAddr: unknown, filterPort: unknown, filterAddr: unknown}
	if hasPort {
		k.byPort = side(protocol.NATViaPort)
	}
	if hasAlt {
		k.byAddr = side(protocol.NATViaAddr)
	}
	if filter[protocol.NATViaMain] > 0 {
		open := func(n int) string {
			if n > 0 {
				return "open"
			}
			return "closed"
		}
		if hasPort {
			k.filterPort = open(filter[protocol.NATViaPort])
		}
		if hasAlt {
			k.filterAddr = open(filter[protocol.NATViaAddr])
		}
	}
	return k
}

// The steps of direct peer-to-peer connections, after RFC 5128 §3.3 and RFC 4787
// REQ-8: endpoint-independent mapping is what hole punching needs, and filtering
// that ignores the source port lets even a peer whose mapping varies in.
const (
	P2PAny              = "any"               // endpoint-independent, lets another port in
	P2PIndependentPeers = "independent_peers" // endpoint-independent, filters by port
	P2PRelay            = "relay"             // the mapping changes with the destination
)

// P2P reads a nat check's metrics for this end's step, or "" when they do not
// tell: a side the two ports disagreed on, or endpoint-independent mapping not
// told from address-dependent for want of the node's second address.
func P2P(c *result.Check) string {
	share := func(id string) (float64, bool) {
		for _, m := range c.Metrics {
			if m.ID == id && m.Value != nil {
				return *m.Value, true
			}
		}
		return 0, false
	}
	byAddr, hasAddr := share("mapping.varies_by_address")
	byPort, hasPort := share("mapping.varies_by_port")
	otherPort, hasOtherPort := share("filter.other_port")
	otherAddr, _ := share("filter.other_address")
	switch {
	case (hasAddr && byAddr > 0 && byAddr < 100) || (hasPort && byPort > 0 && byPort < 100):
		return ""
	case hasAddr && byAddr == 100, hasPort && byPort == 100:
		return P2PRelay
	case !hasAddr:
		return ""
	case otherAddr > 0 || otherPort > 0:
		return P2PAny
	case hasOtherPort:
		return P2PIndependentPeers
	}
	return ""
}

func finishNAT(c *result.Check, p *path, seens []seen, filter [3]int, tcpPreserved *bool) {
	answered, translated, preserved := 0, 0, 0
	for _, s := range seens {
		if ext := s.at[protocol.NATViaMain]; ext.IsValid() {
			answered++
			if ext.Addr() != s.local.Addr() {
				translated++
			}
			if ext.Port() == s.local.Port() {
				preserved++
			}
		}
	}
	c.Metrics = append(c.Metrics,
		result.Count("mapping.sockets", uint64(len(seens))), result.Count("mapping.answered", uint64(answered)))
	if answered == 0 {
		c.Status = result.Invalid
		c.Warnings = append(c.Warnings, msg("nat.warning.unanswered", nil, "mapping.answered"))
		return
	}
	c.Metrics = append(c.Metrics,
		result.Share("mapping.translated", uint64(translated), uint64(answered)),
		result.Share("mapping.port_preserved", uint64(preserved), uint64(answered)))
	hasPort, hasAlt := p.port.IsValid(), p.alt.IsValid()
	k := classify(seens, filter, hasPort, hasAlt)
	for _, side := range []struct {
		id  string
		via int
		has bool
	}{{"mapping.varies_by_port", protocol.NATViaPort, hasPort}, {"mapping.varies_by_address", protocol.NATViaAddr, hasAlt}} {
		if !side.has {
			continue
		}
		compared, varied := sideCounts(seens, side.via)
		c.Metrics = append(c.Metrics, result.Share(side.id, uint64(varied), uint64(compared)))
	}
	c.Metrics = append(c.Metrics, result.Count("filter.control", uint64(filter[protocol.NATViaMain])))
	if filter[protocol.NATViaMain] > 0 {
		if hasPort {
			c.Metrics = append(c.Metrics, result.Count("filter.other_port", uint64(filter[protocol.NATViaPort])))
		}
		if hasAlt {
			c.Metrics = append(c.Metrics, result.Count("filter.other_address", uint64(filter[protocol.NATViaAddr])))
		}
	}
	if tcpPreserved != nil {
		n := uint64(0)
		if *tcpPreserved {
			n = 1
		}
		c.Metrics = append(c.Metrics, result.Share("tcp.port_preserved", n, 1))
	}

	switch {
	case translated == 0:
		c.Inferences = append(c.Inferences, msg("nat.inference.not_translated", nil, "mapping.translated"))
	case translated == answered:
		c.Inferences = append(c.Inferences, msg("nat.inference.translated", nil, "mapping.translated"))
	}
	step := cmp.Or(P2P(c), unknown)
	c.Params["p2p"] = step
	if k.byPort == unstable || k.byAddr == unstable {
		c.Status = result.Warn
		c.Warnings = append(c.Warnings, msg("nat.warning.unstable", nil, "mapping.varies_by_port", "mapping.varies_by_address"))
	} else {
		c.Status = result.Pass
		c.Inferences = append(c.Inferences, mappingMessage(k))
		if m, ok := filteringMessage(k); ok {
			c.Inferences = append(c.Inferences, m)
		}
		c.Inferences = append(c.Inferences, msg("nat.inference.p2p."+step, nil, "mapping.varies_by_port", "mapping.varies_by_address", "filter.other_port", "filter.other_address"))
	}
	switch {
	case !hasPort:
		c.NotProven = append(c.NotProven, msg("nat.not_proven.no_port", nil))
	case k.byPort == unknown:
		c.NotProven = append(c.NotProven, msg("nat.not_proven.port_unanswered", nil))
	}
	switch {
	case !hasAlt:
		c.NotProven = append(c.NotProven, msg("nat.not_proven.no_address", nil))
	case k.byAddr == unknown:
		c.NotProven = append(c.NotProven, msg("nat.not_proven.address_unanswered", nil))
	}
	if filter[protocol.NATViaMain] == 0 {
		c.NotProven = append(c.NotProven, msg("nat.not_proven.filtering", nil, "filter.control"))
	}
}

func mappingMessage(k natClass) result.Message {
	basis := []string{"mapping.varies_by_port", "mapping.varies_by_address"}
	switch {
	case k.byAddr == same:
		return msg("nat.inference.mapping.independent", nil, basis...)
	case k.byPort == varies:
		return msg("nat.inference.mapping.port_dependent", nil, basis...)
	case k.byAddr == varies:
		return msg("nat.inference.mapping.address_dependent", nil, basis...)
	case k.byPort == same:
		return msg("nat.inference.mapping.not_by_port", nil, basis...)
	}
	return msg("nat.inference.mapping.unknown", nil, basis...)
}

func filteringMessage(k natClass) (result.Message, bool) {
	basis := []string{"filter.control", "filter.other_port", "filter.other_address"}
	switch {
	case k.filterAddr == "open":
		return msg("nat.inference.filtering.open", nil, basis...), true
	case k.filterPort == "open" && k.filterAddr == "closed":
		return msg("nat.inference.filtering.address", nil, basis...), true
	case k.filterPort == "open":
		return msg("nat.inference.filtering.not_by_port", nil, basis...), true
	case k.filterPort == "closed":
		return msg("nat.inference.filtering.port", nil, basis...), true
	}
	return result.Message{}, false
}

// sideCounts is how many sockets the node answered both at its STAMP port and
// at via, and in how many the source it saw differed.
func sideCounts(seens []seen, via int) (compared, varied int) {
	for _, s := range seens {
		if s.at[protocol.NATViaMain].IsValid() && s.at[via].IsValid() {
			compared++
			if s.at[via] != s.at[protocol.NATViaMain] {
				varied++
			}
		}
	}
	return compared, varied
}
