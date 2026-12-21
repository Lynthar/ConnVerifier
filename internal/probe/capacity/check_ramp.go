package capacity

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const TCPID = "tcp-capacity"
const TCPMethodVersion = 8

// RampConfig holds the requested settings of a connection-limit measurement.
// Use DefaultRamp to supply the required limits and timeout.
type RampConfig struct {
	Max         int
	Rate        int
	DialTimeout time.Duration
	LocalAddrs  []netip.Addr // none: the control connection's local address

	dial      nodeclient.DialFunc                                                              // control plane; nil: netx
	dialFrom  func(ctx context.Context, local netip.AddrPort, remote string) (net.Conn, error) // nil: netx.DialTCPFrom
	dialUDP   func(ctx context.Context, local netip.AddrPort, remote string) (net.Conn, error) // nil: netx.DialUDPFrom
	heartbeat time.Duration                                                                    // 0: the method's 10 s
	reply     time.Duration                                                                    // 0: the method's 5 s for TCP, 2 s a try for UDP
}

func DefaultRamp() RampConfig {
	return RampConfig{Max: 20000, Rate: 200, DialTimeout: 5 * time.Second}
}

// rampKind is what one protocol's ramp names: its check, catalog prefix and
// metrics (held+".max", attempt+"s", attempt+".timeout" and so on).
type rampKind struct {
	id       string
	version  int
	protocol string
	prefix   string
	held     string
	attempt  string
}

var (
	tcpKind = rampKind{id: TCPID, version: TCPMethodVersion, protocol: "tcp", prefix: "tcp_capacity.", held: "connections", attempt: "dial"}
	udpKind = rampKind{id: UDPID, version: UDPMethodVersion, protocol: "udp", prefix: "udp_capacity.", held: "mappings", attempt: "open"}
)

func newRampCheck(k rampKind, cfg RampConfig, addr, label string) result.Check {
	params := map[string]any{"max": cfg.Max, "rate": cfg.Rate, "dial_timeout_ms": cfg.DialTimeout.Milliseconds()}
	if k == tcpKind {
		params["local_addrs"] = len(cfg.LocalAddrs)
	}
	return result.Check{
		ID: k.id, MethodVersion: k.version,
		Path:    result.Path{Node: addr, Family: nodeclient.Family(addr), Protocol: k.protocol},
		Params:  params,
		Metrics: []result.Metric{},
		Node:    &result.NodeReport{Label: label},
	}
}

type rampLimit string

const (
	limitNetwork      rampLimit = "network"
	limitCeiling      rampLimit = "ceiling"
	limitHostFD       rampLimit = "host_fd"
	limitHostFlows    rampLimit = "host_flows"
	limitHostResource rampLimit = "host_resource"
	limitHostPorts    rampLimit = "host_ports"
	limitNodeBusy     rampLimit = "node_busy"
	limitNodeQuota    rampLimit = "node_quota"
	limitNodeGranted  rampLimit = "node_granted"
	limitNodeFD       rampLimit = "node_fd"
	limitNodeDrops    rampLimit = "node_listen_drops"
	limitNodeUnproven rampLimit = "node_unproven" // TCP: the node closed connections awaiting HELLO at its cap
	limitRate         rampLimit = "rate_limited"
	limitEviction     rampLimit = "eviction"
	limitSession      rampLimit = "session"
	limitInterrupted  rampLimit = "interrupted"
	limitBroken       rampLimit = "path_broken"
	limitNodeRate     rampLimit = "node_rate"  // UDP: the node dropped echoes over its rate
	limitOtherAddr    rampLimit = "other_addr" // UDP: echoes reached the node from another address
)

// At confirmation, active counts connections with a reply to a heartbeat sent
// in that round. On interruption or expiry it is the live count at the stop.
type rampSnapshot struct {
	snapshot
	stop                                       rampLimit
	timeouts, unreachable, resets, otherErrors uint64
	peak, evicted, late                        uint64
	confirmation                               rampConfirmation
	halvings, finalRate, portsUsed, portsTaken uint64
	rampTime                                   time.Duration
	echoOverRate, echoOtherAddr                uint64 // what the node dropped of a UDP run's echoes
}

type rampConfirmation struct {
	initial, lost uint64
}

func (s rampSnapshot) limit(k rampKind, asked int, n *result.NodeReport) rampLimit {
	live := uint64(s.active)
	switch {
	case s.stop == limitSession || s.stop == limitInterrupted:
		return s.stop
	case s.stop == limitBroken:
		return limitBroken
	case s.stop == limitCeiling && n.Granted.Connections < asked:
		return limitNodeGranted
	case s.stop == limitNetwork && s.echoOverRate > 0:
		return limitNodeRate
	case s.stop == limitNetwork && s.echoOtherAddr > 0:
		return limitOtherAddr
	case s.stop == limitNetwork && n.ListenDrops != nil && *n.ListenDrops >= rampConsecutive:
		return limitNodeDrops
	case s.stop == limitNetwork && n.RefusedUnproven != nil && *n.RefusedUnproven > 0:
		return limitNodeUnproven
	case s.stop == limitNetwork && k == tcpKind && n.FDLimit > 0 && uint64(n.LoadStart.Connections)+live+64 >= uint64(n.FDLimit):
		return limitNodeFD
	default:
		return s.stop
	}
}

func finishRampCheck(c *result.Check, k rampKind, cfg RampConfig, s rampSnapshot, h *rttHistogram, resp protocol.SessionResponse, end *protocol.SessionEnd) {
	setSession(c.Node, resp)
	c.Node.FDLimit = resp.Node.FDLimit
	c.Node.LoadEnd = nodeclient.EndLoad(end)
	if end != nil {
		c.Node.ListenDrops = end.ListenDrops
		c.Node.RefusedUnproven = end.RefusedUnproven
		if e := end.Stamp; e != nil {
			s.echoOverRate, s.echoOtherAddr = e.OverRate, e.OtherAddr
		}
	}
	limit := s.limit(k, cfg.Max, c.Node)
	count := uint64(s.active)
	maximum := result.Metric{ID: k.held + ".max", Unit: result.UnitCount, Insufficient: true}
	if s.connects > 0 && limit != limitBroken {
		maximum = result.Count(k.held+".max", count)
		maximum.AtLeast = limit != limitNetwork && limit != limitEviction
	}
	s.dialErrors = s.timeouts + s.unreachable + s.resets + s.otherErrors + s.dialErrorsHost
	a := k.attempt
	c.Metrics = []result.Metric{
		maximum,
		result.Count(k.held+".peak", s.peak),
		result.Count(a+"s", s.connects+s.dialErrors+s.handshakeErrors+s.rejectedBusy+s.rejectedQuota+s.rejectedAuth+s.rejectedOther),
		result.Count(a+"s.ok", s.connects),
		result.Count(a+".timeout", s.timeouts),
		result.Count(a+".unreachable", s.unreachable),
	}
	if k == tcpKind {
		c.Metrics = append(c.Metrics, result.Count("dial.reset", s.resets))
	}
	c.Metrics = append(c.Metrics,
		result.Count(a+".other", s.otherErrors),
		result.Count(a+".host_resource", s.dialErrorsHost))
	if k == tcpKind {
		c.Metrics = append(c.Metrics,
			result.Count("handshake_errors", s.handshakeErrors),
			result.Count("rejected.busy", s.rejectedBusy),
			result.Count("rejected.quota", s.rejectedQuota),
			result.Count("rejected.auth", s.rejectedAuth),
			result.Count("rejected.other", s.rejectedOther))
	}
	c.Metrics = append(c.Metrics,
		result.Count("evicted", s.evicted),
		result.Count("replies.late", s.late),
		result.Count("rate.halvings", s.halvings),
		result.Count("rate.final", s.finalRate),
		result.Count("ports.used", s.portsUsed),
		result.Count("ports.taken", s.portsTaken),
		result.Millis("ramp_ms", s.rampTime, 0))
	counts, samples := h.collect()
	for _, p := range []int{50, 95, 99} {
		c.Metrics = append(c.Metrics, quantileMetric(h, counts, samples, p))
	}
	addHostMetrics(c, s.host)
	evaluateRamp(c, k, cfg, s, limit, count)
}

func evaluateRamp(c *result.Check, k rampKind, cfg RampConfig, s rampSnapshot, limit rampLimit, count uint64) {
	g := c.Node.Granted
	a := k.attempt
	failed := []string{a + ".timeout", a + ".unreachable"}
	if k == tcpKind {
		failed = append(failed, "dial.reset")
	}
	failed = append(failed, a+".other")
	if s.connects == 0 {
		c.Error = admissionError(s.snapshot, k.prefix,
			append(append([]string{a + "s.ok"}, failed...), a+".host_resource"), []string{a + "s.ok", a + ".host_resource"})
		switch {
		case c.Error != nil:
			c.Status = result.Error
		case s.rejectedBusy+s.rejectedQuota > 0:
			c.Status = result.Invalid
			c.Warnings = nodeLimitWarnings(s.snapshot, cfg.Max, g.Connections, k.prefix)
		default:
			c.Status = result.Invalid
			c.Warnings = append(c.Warnings, msg(k.prefix+"warning.ended_before_connect", nil, a+"s.ok", a+"s"))
		}
	} else {
		m := msg(k.prefix+"limit."+string(limit), map[string]any{"count": count}, k.held+".max")
		c.Status = result.Warn
		switch limit {
		case limitNetwork:
			c.Status = result.Pass
			m.Basis = append(m.Basis, failed...)
			if k == tcpKind {
				m.Basis = append(m.Basis, "handshake_errors")
			}
		case limitCeiling:
			c.Status = result.Pass
		case limitBroken:
			c.Status = result.Invalid
			m.Params = map[string]any{"lost": s.confirmation.lost}
			m.Basis = []string{"evicted", k.held + ".peak"}
		case limitHostFD:
			m.Params["limit"] = s.host.fdLimit
			m.Basis = append(m.Basis, "host.fd_limit")
		case limitHostFlows:
			m.Params["limit"] = s.host.flowLimit
			m.Basis = append(m.Basis, "host.flow_limit")
		case limitHostResource:
			m.Basis = append(m.Basis, a+".host_resource")
		case limitHostPorts:
			m.Basis = append(m.Basis, "ports.used", "ports.taken")
		case limitNodeBusy:
			m.Basis = append(m.Basis, "rejected.busy")
		case limitNodeQuota:
			m.Basis = append(m.Basis, "rejected.quota")
		case limitNodeGranted:
			m.Params["granted"], m.Params["asked"] = g.Connections, cfg.Max
		case limitNodeFD:
			m.Params["limit"] = c.Node.FDLimit
		case limitNodeDrops:
			m.Params["drops"] = *c.Node.ListenDrops
		case limitNodeUnproven:
			m.Params["refused"] = *c.Node.RefusedUnproven
		case limitNodeRate:
			m.Params["dropped"] = s.echoOverRate
		case limitOtherAddr:
			m.Params["dropped"] = s.echoOtherAddr
		case limitEviction:
			m.Params["evicted"] = s.evicted
			m.Basis = append(m.Basis, "evicted")
		case limitRate:
			m.Basis = append(m.Basis, "rate.halvings", "rate.final")
		}
		c.Inferences = append(c.Inferences, m)
	}
	if s.halvings > 0 && limit != limitRate {
		c.Inferences = append(c.Inferences, msg(k.prefix+"note.rate_halved",
			map[string]any{"halvings": s.halvings}, "rate.halvings", "rate.final"))
	}
	if s.late > 0 {
		c.Inferences = append(c.Inferences, msg(k.prefix+"note.late_replies",
			map[string]any{"count": s.late}, "replies.late"))
	}
	if s.handshakeErrors > 0 && limit != limitNetwork {
		c.NotProven = append(c.NotProven, msg(k.prefix+"not_proven.handshake_errors",
			map[string]any{"count": s.handshakeErrors}, "handshake_errors"))
	}
	if g.DialRate < cfg.Rate {
		c.Warnings = append(c.Warnings, msg(k.prefix+"warning.dial_rate_cut",
			map[string]any{"asked": cfg.Rate, "granted": g.DialRate}))
	}
}
