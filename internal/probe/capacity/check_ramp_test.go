package capacity

import (
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/share"
)

func rampSession(cfg RampConfig) protocol.SessionResponse {
	return protocol.SessionResponse{
		ObservedAddr: "198.51.100.7:51234",
		Granted:      protocol.Limits{Connections: cfg.Max, DialRate: cfg.Rate, DurationS: 3600, IdleTimeoutS: 60},
		Node: protocol.NodeInfo{
			Version: "v0.0.0-test",
			Load:    protocol.Load{Sessions: 1, Connections: 12, MaxConnections: 20000, UptimeS: 86400},
		},
	}
}

func rampResult(cfg RampConfig, s rampSnapshot, h *rttHistogram, resp protocol.SessionResponse, end *protocol.SessionEnd) result.Check {
	c := newRampCheck(tcpKind, cfg, "192.0.2.10:7443", "tokyo-test")
	finishRampCheck(&c, tcpKind, cfg, s, h, resp, end)
	return c
}

func TestRampSessionFailure(t *testing.T) {
	c := newRampCheck(tcpKind, DefaultRamp(), "[2001:db8::10]:7443", "test")
	nodeclient.Failed(&c, &nodeclient.Error{Kind: nodeclient.KindIdentity})
	if c.Status != result.Error || c.Error == nil || c.Error.Key != "session.error.node_identity" ||
		c.Path.Family != "ipv6" || c.Node.Granted != nil || len(c.Metrics) != 0 {
		t.Fatalf("session failure = %+v", c)
	}
}

// Rule 1 takes priority even when several kinds of failure were observed.
func TestRampNoAdmission(t *testing.T) {
	cfg := DefaultRamp()
	for _, tt := range []struct {
		name  string
		s     rampSnapshot
		err   string
		warns []string
	}{
		{"ticket first", rampSnapshot{snapshot: snapshot{rejectedAuth: 1}, resets: 1}, "error.rejected_auth", nil},
		{"host resources only", rampSnapshot{snapshot: snapshot{dialErrorsHost: 2}}, "error.no_connection_host_resource", nil},
		{"mixed dial failures", rampSnapshot{snapshot: snapshot{dialErrorsHost: 1}, timeouts: 1}, "error.no_connection", nil},
		{"handshake", rampSnapshot{snapshot: snapshot{handshakeErrors: 1}, stop: limitNetwork}, "error.handshake_failed", nil},
		{"refusals", rampSnapshot{snapshot: snapshot{rejectedBusy: 1, rejectedQuota: 1}}, "", []string{"tcp_capacity.warning.node_busy", "tcp_capacity.warning.node_quota"}},
		{"other rejection", rampSnapshot{snapshot: snapshot{rejectedOther: 1}}, "", []string{"tcp_capacity.warning.ended_before_connect"}},
		{"interrupted", rampSnapshot{stop: limitInterrupted}, "", []string{"tcp_capacity.warning.ended_before_connect"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := rampResult(cfg, tt.s, nil, rampSession(cfg), nil)
			if tt.err != "" {
				if c.Status != result.Error || c.Error == nil || c.Error.Key != "tcp_capacity."+tt.err {
					t.Fatalf("status %s error %+v", c.Status, c.Error)
				}
			} else if c.Status != result.Invalid || c.Error != nil {
				t.Fatalf("status %s error %+v", c.Status, c.Error)
			}
			if !slices.Equal(messageKeys(c.Warnings), tt.warns) {
				t.Errorf("warnings %v, want %v", c.Warnings, tt.warns)
			}
			if m := c.Metrics[0]; m.ID != "connections.max" || !m.Insufficient || m.Value != nil || m.AtLeast {
				t.Errorf("capacity without an admission: %+v", m)
			}
			checkRampMessages(t, c)
		})
	}
}

// Rows follow rules 2–6 of the method document. The node starts with 12 connections.
func TestRampStatusRules(t *testing.T) {
	cfg := DefaultRamp()
	cfg.Max = 100
	zero, few, drops, refused := uint64(0), uint64(9), uint64(10), uint64(1)
	for _, tt := range []struct {
		name               string
		stop               rampLimit
		live, before, lost int
		grant, nodeFD      int
		drops, refused     *uint64
		reason             rampLimit
		status             result.Status
		max                int // -1: no estimate
		lower              bool
	}{
		{"2 path broke", limitBroken, 89, 100, 11, 100, 165, &drops, nil, limitBroken, result.Invalid, -1, false},
		{"3 host fd", limitHostFD, 68, 68, 0, 100, 0, nil, nil, limitHostFD, result.Warn, 68, true},
		{"3 host flows", limitHostFlows, 69, 69, 0, 100, 0, nil, nil, limitHostFlows, result.Warn, 69, true},
		{"3 host resource", limitHostResource, 72, 72, 0, 100, 0, nil, nil, limitHostResource, result.Warn, 72, true},
		{"3 host ports", limitHostPorts, 30, 30, 0, 100, 0, nil, nil, limitHostPorts, result.Warn, 30, true},
		{"3 node busy", limitNodeBusy, 50, 50, 0, 100, 0, nil, nil, limitNodeBusy, result.Warn, 50, true},
		{"3 node quota", limitNodeQuota, 65, 65, 0, 100, 0, nil, nil, limitNodeQuota, result.Warn, 65, true},
		{"3 node grant", limitCeiling, 40, 40, 0, 40, 0, nil, nil, limitNodeGranted, result.Warn, 40, true},
		{"3 node descriptor boundary", limitNetwork, 50, 50, 0, 100, 126, &zero, nil, limitNodeFD, result.Warn, 50, true},
		{"3 node drops", limitNetwork, 70, 70, 0, 100, 0, &drops, nil, limitNodeDrops, result.Warn, 70, true},
		{"3 node drops and fd", limitNetwork, 70, 70, 0, 100, 146, &drops, nil, limitNodeDrops, result.Warn, 70, true},
		{"3 node closed connections awaiting HELLO", limitNetwork, 70, 70, 0, 100, 0, &zero, &refused, limitNodeUnproven, result.Warn, 70, true},
		{"6 node closed none awaiting HELLO", limitNetwork, 70, 70, 0, 100, 0, &zero, &zero, limitNetwork, result.Pass, 70, false},
		{"6 a few node drops", limitNetwork, 70, 70, 0, 100, 0, &few, nil, limitNetwork, result.Pass, 70, false},
		{"3 session during confirmation", limitSession, 45, 70, 25, 100, 0, nil, nil, limitSession, result.Warn, 45, true},
		{"3 interrupted during confirmation", limitInterrupted, 17, 30, 13, 100, 0, nil, nil, limitInterrupted, result.Warn, 17, true},
		{"4 eviction", limitEviction, 45, 48, 3, 100, 90, &drops, nil, limitEviction, result.Warn, 45, false},
		{"5 rate-limited", limitRate, 60, 60, 0, 100, 0, nil, nil, limitRate, result.Warn, 60, true},
		{"6 node has room", limitNetwork, 50, 50, 0, 100, 127, &zero, nil, limitNetwork, result.Pass, 50, false},
		{"6 below a reduced grant", limitNetwork, 50, 50, 0, 60, 0, nil, nil, limitNetwork, result.Pass, 50, false},
		{"6 ceiling", limitCeiling, 100, 100, 0, 100, 0, nil, nil, limitCeiling, result.Pass, 100, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := rampSnapshot{
				snapshot: snapshot{connects: 100, active: int64(tt.live), host: hostLimits{fdLimit: 100, flowLimit: 197}},
				stop:     tt.stop, peak: 100, evicted: max(11, uint64(tt.lost)),
				confirmation: rampConfirmation{initial: uint64(tt.before), lost: uint64(tt.lost)},
			}
			resp := rampSession(cfg)
			resp.Granted.Connections, resp.Node.FDLimit = tt.grant, tt.nodeFD
			c := rampResult(cfg, s, nil, resp, &protocol.SessionEnd{ListenDrops: tt.drops, RefusedUnproven: tt.refused})
			if c.Status != tt.status || len(c.Inferences) != 1 || c.Inferences[0].Key != "tcp_capacity.limit."+string(tt.reason) {
				t.Fatalf("status %s inferences %v", c.Status, c.Inferences)
			}
			m := c.Metrics[0]
			if m.ID != "connections.max" || m.AtLeast != tt.lower || m.Insufficient != (tt.max < 0) || (m.Value == nil) != (tt.max < 0) {
				t.Fatalf("connections.max = %+v", m)
			}
			p := c.Inferences[0].Params
			if tt.max >= 0 {
				if *m.Value != float64(tt.max) || p["count"] != uint64(tt.max) {
					t.Errorf("metric %v and message %v, want %d", *m.Value, p, tt.max)
				}
			} else if p["lost"] != uint64(tt.lost) {
				t.Errorf("lost count: %v", p)
			}
			checkRampMessages(t, c)
		})
	}
}

func checkRampMessages(t *testing.T, c result.Check) {
	t.Helper()
	messages := slices.Concat(c.Inferences, c.NotProven, c.Warnings)
	if c.Error != nil {
		messages = append(messages, *c.Error)
	}
	for _, m := range messages {
		for _, id := range m.Basis {
			if !slices.ContainsFunc(c.Metrics, func(metric result.Metric) bool { return metric.ID == id }) {
				t.Errorf("%s cites missing metric %s", m.Key, id)
			}
		}
	}
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range messages {
			if text := report.Message(cat, m); !cat.Has(m.Key) || strings.ContainsAny(text, "{}") {
				t.Errorf("%s unresolved message: %s", lang, text)
			}
		}
	}
}

func TestRampSupplementalMessages(t *testing.T) {
	cfg := DefaultRamp()
	s := rampSnapshot{
		snapshot: snapshot{connects: 40, active: 40, handshakeErrors: 2},
		stop:     limitNetwork, halvings: 1, finalRate: 80,
	}
	resp := rampSession(cfg)
	resp.Granted.DialRate = 160
	for _, tt := range []struct {
		stop       rampLimit
		status     result.Status
		inferences []string
		uncertain  bool
	}{
		{limitNetwork, result.Pass, []string{"tcp_capacity.limit.network", "tcp_capacity.note.rate_halved"}, false},
		{limitCeiling, result.Pass, []string{"tcp_capacity.limit.ceiling", "tcp_capacity.note.rate_halved"}, true},
		{limitRate, result.Warn, []string{"tcp_capacity.limit.rate_limited"}, true},
	} {
		s.stop = tt.stop
		c := rampResult(cfg, s, nil, resp, nil)
		if c.Status != tt.status || !slices.Equal(messageKeys(c.Inferences), tt.inferences) ||
			!slices.Equal(messageKeys(c.Warnings), []string{"tcp_capacity.warning.dial_rate_cut"}) ||
			slices.Contains(messageKeys(c.NotProven), "tcp_capacity.not_proven.handshake_errors") != tt.uncertain {
			t.Fatalf("%s: status %s inferences %v warnings %v not proven %v", tt.stop, c.Status, c.Inferences, c.Warnings, c.NotProven)
		}
		checkRampMessages(t, c)
	}
}

func goldenRamp() result.Run {
	cfg := DefaultRamp()
	cfg.LocalAddrs = []netip.Addr{netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr("192.0.2.21")}
	s := rampSnapshot{
		snapshot: snapshot{connects: 640, active: 640, host: hostLimits{fdLimit: 8192, ephemeralPorts: 16384}},
		stop:     limitNetwork, timeouts: 16, unreachable: 5, resets: 2, confirmation: rampConfirmation{initial: 640}, peak: 640,
		finalRate: 200, portsUsed: 665, portsTaken: 2, rampTime: 12 * time.Second,
	}
	h := newRttHistogram()
	for i := range 1920 {
		h.Record(time.Duration(20+i%16) * time.Millisecond)
	}
	resp := rampSession(cfg)
	resp.Node.FDLimit = 65536
	zero := uint64(0)
	end := &protocol.SessionEnd{
		Node:        protocol.NodeInfo{Load: protocol.Load{Connections: 12, MaxConnections: 20000, UptimeS: 86433}},
		ListenDrops: &zero,
	}
	c := rampResult(cfg, s, h, resp, end)
	c.ElapsedMs = 33000
	return syntheticRun(c)
}

func TestRampResultGolden(t *testing.T) {
	run := goldenRamp()
	checkResultGolden(t, "ramp", run)
	checkRampMessages(t, run.Checks[0])
	c := run.Checks[0]
	if c.ID != TCPID || c.MethodVersion != TCPMethodVersion || c.Params["local_addrs"] != 2 ||
		metric(t, c, "dials") != 663 || metric(t, c, "ports.used") != 665 || metric(t, c, "ports.taken") != 2 {
		t.Fatalf("ramp counts or identity: %+v", c)
	}
	shared, err := share.Redact(run)
	if err != nil {
		t.Fatal(err)
	}
	n := shared.Checks[0].Node
	if n.ObservedAddr != "" || n.FDLimit != 65536 || n.ListenDrops == nil || *n.ListenDrops != 0 {
		t.Fatalf("shared node report: %+v", n)
	}
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := report.Text(&b, run, cat); err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(b.String(), "{}") || strings.Contains(b.String(), "metric.") || strings.Contains(b.String(), "param.") {
			t.Errorf("%s: unresolved text in %s", lang, b.String())
		}
	}
}

func TestRampUnknownCounters(t *testing.T) {
	cfg := DefaultRamp()
	c := rampResult(cfg, rampSnapshot{stop: limitInterrupted}, nil, rampSession(cfg), nil)
	if c.Node.LoadEnd != nil || c.Node.FDLimit != 0 || c.Node.ListenDrops != nil ||
		slices.ContainsFunc(c.Metrics, func(m result.Metric) bool { return strings.HasPrefix(m.ID, "host.") }) {
		t.Fatalf("invented host or node counters: %+v", c)
	}
	var buf bytes.Buffer
	if err := report.JSON(&buf, syntheticRun(c)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "fd_limit") || strings.Contains(buf.String(), "listen_drops") {
		t.Error("unknown counters in JSON")
	}
}
