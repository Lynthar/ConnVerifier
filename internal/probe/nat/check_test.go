package nat

import (
	"net/netip"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

func testPath(family string, port, alt bool) *path {
	p := &path{family: family, grant: protocol.NATGrant{MSS: 1460}}
	if family == "ipv6" {
		p.local, p.main = netip.MustParseAddr("2001:db8::7"), netip.MustParseAddrPort("[2001:db8::10]:7443")
	} else {
		p.local, p.main = netip.MustParseAddr("192.168.1.7"), netip.MustParseAddrPort("192.0.2.10:7443")
	}
	if port {
		p.port = netip.AddrPortFrom(p.main.Addr(), 7445)
	}
	if alt {
		p.alt = netip.AddrPortFrom(p.main.Addr().Next(), 7443)
	}
	return p
}

func dir(lo, hi int, visible bool, tooBig int) direction {
	return direction{s: search{Lo: lo, Hi: hi}, ok: true, visible: visible, tooBig: tooBig}
}

func keys(ms []result.Message) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Key)
	}
	return out
}

// The rows follow the status rules of docs/methods/pmtu.md.
func TestPMTUStatusRules(t *testing.T) {
	for _, tt := range []struct {
		name     string
		family   string
		up, down direction
		mss      int
		status   result.Status
		warnings []string
		notes    []string // NotProven
	}{
		{"1 the smallest probe gets no answer", "ipv4", direction{}, direction{}, 1460, result.Invalid, []string{"pmtu.warning.unanswered"},
			[]string{"pmtu.not_proven.unanswered", "pmtu.not_proven.unanswered"}},
		{"2 the path dies during the search", "ipv4", direction{s: search{Lo: 1200, Hi: 1500, Stopped: true, Retries: maxRetries}, ok: true, visible: true}, dir(1500, 0, true, 0), 1460,
			result.Invalid, []string{"pmtu.warning.unstable"}, nil},
		{"3 a black hole", "ipv4", dir(1400, 1401, true, 0), dir(1400, 1401, true, 1), 1460, result.Warn, []string{"pmtu.warning.black_hole"}, nil},
		{"3 no black hole where ICMP cannot be seen", "ipv4", dir(1400, 1401, false, 0), dir(1500, 0, true, 0), 1460, result.Pass, nil,
			[]string{"pmtu.not_proven.icmp"}},
		{"4 too small for QUIC", "ipv4", dir(1220, 1221, true, 1), dir(1220, 1221, true, 1), 1180, result.Warn,
			[]string{"pmtu.warning.quic", "pmtu.warning.quic"}, nil},
		{"5 under the IPv6 minimum", "ipv6", dir(1270, 1271, true, 1), dir(1500, 0, true, 0), 1440, result.Warn,
			[]string{"pmtu.warning.ipv6_minimum"}, nil},
		{"6 PPPoE, told by ICMP", "ipv4", dir(1492, 1493, true, 2), dir(1492, 1493, true, 1), 1452, result.Pass, nil, nil},
		{"6 full size", "ipv4", dir(1500, 0, true, 0), dir(1500, 0, false, 0), 1460, result.Pass, nil, nil},
		{"3 no black hole when the probes came back split", "ipv4", direction{s: search{Lo: 1492, Hi: 1493}, ok: true, fragmented: 2}, dir(1492, 1493, false, 0), 1452,
			result.Pass, nil, []string{"pmtu.not_proven.icmp"}},
		{"6 no size toward the node without DF or a node that tells", "ipv4", direction{blind: true}, dir(1492, 1493, false, 0), 1452,
			result.Pass, nil, []string{"pmtu.not_proven.no_df", "pmtu.not_proven.icmp"}},
		{"6 search cut short", "ipv4", direction{s: search{Lo: 1300, Hi: 1500, Stopped: true}, ok: true, visible: true, tooBig: 1}, dir(1500, 0, true, 0), 1460,
			result.Pass, nil, []string{"pmtu.not_proven.search"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := testPath(tt.family, true, true)
			p.grant.MSS = tt.mss
			c := newCheck(PMTUID, p.main.String(), "test")
			finishPMTU(&c, p, tt.up, tt.down, 1500)
			if c.Status != tt.status || !equal(keys(c.Warnings), tt.warnings) || !equal(keys(c.NotProven), tt.notes) {
				t.Fatalf("status %s, warnings %v, not proven %v", c.Status, keys(c.Warnings), keys(c.NotProven))
			}
		})
	}
}

func TestPMTUSeesClamping(t *testing.T) {
	p := testPath("ipv4", true, true)
	p.grant.MSS = 1452
	c := newCheck(PMTUID, p.main.String(), "test")
	finishPMTU(&c, p, dir(1500, 0, true, 0), dir(1500, 0, true, 0), 1500)
	if !hasKey(c.Inferences, "pmtu.inference.mss_clamped") {
		t.Fatalf("inferences = %v", keys(c.Inferences))
	}
}

func mapped(local string, main, port, alt string) seen {
	s := seen{local: netip.MustParseAddrPort(local)}
	for i, a := range []string{main, port, alt} {
		if a != "" {
			s.at[i] = netip.MustParseAddrPort(a)
		}
	}
	return s
}

// The rows follow the status rules of docs/methods/nat.md and the P2P steps.
func TestNATStatusRules(t *testing.T) {
	const ext = "203.0.113.5"
	eim := []seen{
		mapped("192.168.1.7:5000", ext+":5000", ext+":5000", ext+":5000"),
		mapped("192.168.1.7:5001", ext+":5001", ext+":5001", ext+":5001"),
	}
	apdm := []seen{
		mapped("192.168.1.7:5000", ext+":61000", ext+":61001", ext+":61002"),
		mapped("192.168.1.7:5001", ext+":61003", ext+":61004", ext+":61005"),
	}
	adm := []seen{
		mapped("192.168.1.7:5000", ext+":5000", ext+":5000", ext+":61002"),
		mapped("192.168.1.7:5001", ext+":5001", ext+":5001", ext+":61005"),
	}
	mixed := []seen{
		mapped("192.168.1.7:5000", ext+":5000", ext+":5000", ext+":5000"),
		mapped("192.168.1.7:5001", ext+":61003", ext+":61004", ext+":61005"),
	}
	for _, tt := range []struct {
		name      string
		seens     []seen
		filter    [3]int
		port, alt bool
		status    result.Status
		infer     []string
	}{
		{"1 no answer", []seen{mapped("192.168.1.7:5000", "", "", ""), mapped("192.168.1.7:5001", "", "", "")}, [3]int{}, true, true,
			result.Invalid, nil},
		{"2 the sockets disagree", mixed, [3]int{3, 0, 0}, true, true, result.Warn, []string{"nat.inference.translated"}},
		{"3 endpoint-independent, open", eim, [3]int{3, 3, 3}, true, true, result.Pass,
			[]string{"nat.inference.translated", "nat.inference.mapping.independent", "nat.inference.filtering.open", "nat.inference.p2p.any"}},
		{"3 endpoint-independent, address-dependent filtering", eim, [3]int{3, 3, 0}, true, true, result.Pass,
			[]string{"nat.inference.translated", "nat.inference.mapping.independent", "nat.inference.filtering.address", "nat.inference.p2p.any"}},
		{"3 endpoint-independent, port-dependent filtering", eim, [3]int{3, 0, 0}, true, true, result.Pass,
			[]string{"nat.inference.translated", "nat.inference.mapping.independent", "nat.inference.filtering.port", "nat.inference.p2p.independent_peers"}},
		{"3 address-and-port-dependent", apdm, [3]int{3, 0, 0}, true, true, result.Pass,
			[]string{"nat.inference.translated", "nat.inference.mapping.port_dependent", "nat.inference.filtering.port", "nat.inference.p2p.relay"}},
		{"3 address-dependent", adm, [3]int{3, 0, 0}, true, true, result.Pass,
			[]string{"nat.inference.translated", "nat.inference.mapping.address_dependent", "nat.inference.filtering.port", "nat.inference.p2p.relay"}},
		{"3 no alternate address", eim, [3]int{3, 3, 0}, true, false, result.Pass,
			[]string{"nat.inference.translated", "nat.inference.mapping.not_by_port", "nat.inference.filtering.not_by_port", "nat.inference.p2p.unknown"}},
		{"3 filtering control lost", eim, [3]int{0, 0, 0}, true, true, result.Pass,
			[]string{"nat.inference.translated", "nat.inference.mapping.independent", "nat.inference.p2p.unknown"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := testPath("ipv4", tt.port, tt.alt)
			c := newCheck(NATID, p.main.String(), "test")
			finishNAT(&c, p, tt.seens, tt.filter, nil)
			if c.Status != tt.status || !equal(keys(c.Inferences), tt.infer) {
				t.Fatalf("status %s, inferences %v, warnings %v", c.Status, keys(c.Inferences), keys(c.Warnings))
			}
		})
	}
}

func TestInboundRules(t *testing.T) {
	for _, tt := range []struct {
		name     string
		family   string
		observed string
		resp     protocol.CallbackResponse
		tcp      bool
		udp      int
		infer    []string
	}{
		{"behind a NAT", "ipv4", "203.0.113.5:40000", protocol.CallbackResponse{TCP: protocol.CallbackTimeout, UDP: 3}, false, 0,
			[]string{"inbound.inference.blocked_nat", "inbound.inference.blocked_nat"}},
		{"IPv6 firewall", "ipv6", "[2001:db8::7]:40000", protocol.CallbackResponse{TCP: protocol.CallbackTimeout, UDP: 3}, false, 0,
			[]string{"inbound.inference.blocked", "inbound.inference.blocked"}},
		{"IPv6 open", "ipv6", "[2001:db8::7]:40000", protocol.CallbackResponse{TCP: protocol.CallbackConnected, UDP: 3}, true, 3,
			[]string{"inbound.inference.reached", "inbound.inference.reached", "inbound.inference.exposed"}},
		{"something else answered", "ipv4", "203.0.113.5:40000", protocol.CallbackResponse{TCP: protocol.CallbackConnected, UDP: 3}, false, 0,
			[]string{"inbound.inference.blocked_nat", "inbound.inference.blocked_nat", "inbound.inference.answered_elsewhere"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := testPath(tt.family, true, true)
			p.observed = netip.MustParseAddrPort(tt.observed)
			c := newCheck(InboundID, p.main.String(), "test")
			finishInbound(&c, p, 40001, tt.resp, nil, &arrivals{tcp: tt.tcp, udp: tt.udp})
			if c.Status != result.Pass || !equal(keys(c.Inferences), tt.infer) {
				t.Fatalf("status %s, inferences %v", c.Status, keys(c.Inferences))
			}
		})
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
