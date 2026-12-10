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
const TCPMethodVersion = 6

// RampConfig holds the requested settings of a connection-limit measurement.
// Use DefaultRamp to supply the required limits and timeout.
type RampConfig struct {
	Max         int
	Rate        int
	DialTimeout time.Duration
	LocalAddrs  []netip.Addr // none: the control connection's local address

	dial      nodeclient.DialFunc                                                              // control plane; nil: netx
	dialFrom  func(ctx context.Context, local netip.AddrPort, remote string) (net.Conn, error) // nil: netx.DialTCPFrom
	heartbeat time.Duration                                                                    // 0: the method's 10 s
	reply     time.Duration                                                                    // 0: the method's 5 s
}

func DefaultRamp() RampConfig {
	return RampConfig{Max: 20000, Rate: 200, DialTimeout: 5 * time.Second}
}

func newRampCheck(cfg RampConfig, addr, label string) result.Check {
	return result.Check{
		ID: TCPID, MethodVersion: TCPMethodVersion,
		Path: result.Path{Node: addr, Family: nodeclient.Family(addr), Protocol: "tcp"},
		Params: map[string]any{
			"max": cfg.Max, "rate": cfg.Rate,
			"dial_timeout_ms": cfg.DialTimeout.Milliseconds(), "local_addrs": len(cfg.LocalAddrs),
		},
		Metrics: []result.Metric{},
		Node:    &result.NodeReport{Label: label},
	}
}

type rampLimit string

const (
	limitNetwork      rampLimit = "network"
	limitCeiling      rampLimit = "ceiling"
	limitHostFD       rampLimit = "host_fd"
	limitHostResource rampLimit = "host_resource"
	limitHostPorts    rampLimit = "host_ports"
	limitNodeBusy     rampLimit = "node_busy"
	limitNodeQuota    rampLimit = "node_quota"
	limitNodeGranted  rampLimit = "node_granted"
	limitNodeFD       rampLimit = "node_fd"
	limitNodeDrops    rampLimit = "node_listen_drops"
	limitRate         rampLimit = "rate_limited"
	limitEviction     rampLimit = "eviction"
	limitSession      rampLimit = "session"
	limitInterrupted  rampLimit = "interrupted"
	limitBroken       rampLimit = "path_broken"
)

// At confirmation, active counts connections with a reply to a heartbeat sent
// in that round. On interruption or expiry it is the live count at the stop.
type rampSnapshot struct {
	snapshot
	stop                                       rampLimit
	timeouts, unreachable, resets, otherErrors uint64
	peak, evicted                              uint64
	confirmation                               rampConfirmation
	halvings, finalRate, portsUsed, portsTaken uint64
	rampTime                                   time.Duration
}

type rampConfirmation struct {
	initial, lost uint64
}

func (s rampSnapshot) limit(asked int, n *result.NodeReport) rampLimit {
	live := uint64(s.active)
	switch {
	case s.stop == limitSession || s.stop == limitInterrupted:
		return s.stop
	case s.stop == limitBroken:
		return limitBroken
	case s.stop == limitCeiling && n.Granted.Connections < asked:
		return limitNodeGranted
	case s.stop == limitNetwork && n.ListenDrops != nil && *n.ListenDrops > 0:
		return limitNodeDrops
	case s.stop == limitNetwork && n.FDLimit > 0 && uint64(n.LoadStart.Connections)+live+64 >= uint64(n.FDLimit):
		return limitNodeFD
	default:
		return s.stop
	}
}

func finishRampCheck(c *result.Check, cfg RampConfig, s rampSnapshot, h *rttHistogram, resp protocol.SessionResponse, end *protocol.SessionEnd) {
	setSession(c.Node, resp)
	c.Node.FDLimit = resp.Node.FDLimit
	c.Node.LoadEnd = nodeclient.EndLoad(end)
	if end != nil {
		c.Node.ListenDrops = end.ListenDrops
	}
	limit := s.limit(cfg.Max, c.Node)
	count := uint64(s.active)
	maximum := result.Metric{ID: "connections.max", Unit: result.UnitCount, Insufficient: true}
	if s.connects > 0 && limit != limitBroken {
		maximum = result.Count("connections.max", count)
		maximum.AtLeast = limit != limitNetwork && limit != limitEviction
	}
	s.dialErrors = s.timeouts + s.unreachable + s.resets + s.otherErrors + s.dialErrorsHost
	dials := s.connects + s.dialErrors + s.handshakeErrors + s.rejectedBusy + s.rejectedQuota + s.rejectedAuth + s.rejectedOther
	c.Metrics = []result.Metric{
		maximum,
		result.Count("connections.peak", s.peak),
		result.Count("dials", dials),
		result.Count("dials.ok", s.connects),
		result.Count("dial.timeout", s.timeouts),
		result.Count("dial.unreachable", s.unreachable),
		result.Count("dial.reset", s.resets),
		result.Count("dial.other", s.otherErrors),
		result.Count("dial.host_resource", s.dialErrorsHost),
		result.Count("handshake_errors", s.handshakeErrors),
		result.Count("rejected.busy", s.rejectedBusy),
		result.Count("rejected.quota", s.rejectedQuota),
		result.Count("rejected.auth", s.rejectedAuth),
		result.Count("rejected.other", s.rejectedOther),
		result.Count("evicted", s.evicted),
		result.Count("rate.halvings", s.halvings),
		result.Count("rate.final", s.finalRate),
		result.Count("ports.used", s.portsUsed),
		result.Count("ports.taken", s.portsTaken),
		result.Millis("ramp_ms", s.rampTime, 0),
	}
	counts, samples := h.collect()
	for _, p := range []int{50, 95, 99} {
		c.Metrics = append(c.Metrics, quantileMetric(h, counts, samples, p))
	}
	addHostMetrics(c, s.host)
	evaluateRamp(c, cfg, s, limit, count)
}

func evaluateRamp(c *result.Check, cfg RampConfig, s rampSnapshot, limit rampLimit, count uint64) {
	g := c.Node.Granted
	if s.connects == 0 {
		c.Error = admissionError(s.snapshot, "tcp_capacity.",
			[]string{"dials.ok", "dial.timeout", "dial.unreachable", "dial.reset", "dial.other", "dial.host_resource"},
			[]string{"dials.ok", "dial.host_resource"})
		switch {
		case c.Error != nil:
			c.Status = result.Error
		case s.rejectedBusy+s.rejectedQuota > 0:
			c.Status = result.Invalid
			c.Warnings = nodeLimitWarnings(s.snapshot, cfg.Max, g.Connections, "tcp_capacity.")
		default:
			c.Status = result.Invalid
			c.Warnings = append(c.Warnings, msg("tcp_capacity.warning.ended_before_connect", nil, "dials.ok", "dials"))
		}
	} else {
		m := msg("tcp_capacity.limit."+string(limit), map[string]any{"count": count}, "connections.max")
		c.Status = result.Warn
		switch limit {
		case limitNetwork:
			c.Status = result.Pass
			m.Basis = append(m.Basis, "dial.timeout", "dial.unreachable", "dial.reset", "dial.other", "handshake_errors")
		case limitCeiling:
			c.Status = result.Pass
		case limitBroken:
			c.Status = result.Invalid
			m.Params = map[string]any{"lost": s.confirmation.lost}
			m.Basis = []string{"evicted", "connections.peak"}
		case limitHostFD:
			m.Params["limit"] = s.host.fdLimit
			m.Basis = append(m.Basis, "host.fd_limit")
		case limitHostResource:
			m.Basis = append(m.Basis, "dial.host_resource")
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
		case limitEviction:
			m.Params["evicted"] = s.evicted
			m.Basis = append(m.Basis, "evicted")
		case limitRate:
			m.Basis = append(m.Basis, "rate.halvings", "rate.final")
		}
		c.Inferences = append(c.Inferences, m)
	}
	if s.halvings > 0 && limit != limitRate {
		c.Inferences = append(c.Inferences, msg("tcp_capacity.note.rate_halved",
			map[string]any{"halvings": s.halvings}, "rate.halvings", "rate.final"))
	}
	if s.handshakeErrors > 0 && limit != limitNetwork {
		c.NotProven = append(c.NotProven, msg("tcp_capacity.not_proven.handshake_errors",
			map[string]any{"count": s.handshakeErrors}, "handshake_errors"))
	}
	if g.DialRate < cfg.Rate {
		c.Warnings = append(c.Warnings, msg("tcp_capacity.warning.dial_rate_cut",
			map[string]any{"asked": cfg.Rate, "granted": g.DialRate}))
	}
}
