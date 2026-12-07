package udpload

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/probe/traffic"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/udpstp"
)

var update = flag.Bool("update", false, "rewrite golden files")

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// subs is one-second sub-intervals of full IPv4 datagrams at those Mbit/s of IP
// packets, each with one datagram in a hundred lost.
func subs(mbps ...float64) []protocol.UDPSTPSubInterval {
	out := make([]protocol.UDPSTPSubInterval, len(mbps))
	for i, r := range mbps {
		n := uint32(r * 1e6 / 8 / udpstp.MaxPacket)
		out[i] = protocol.UDPSTPSubInterval{
			Datagrams: n, Bytes: uint64(n) * 1222, Micros: 1_000_000, AccumMs: uint32(1000 * (i + 1)),
			Counts:    protocol.UDPSTPCounts{Lost: n / 100, DelayVarMax: 34, DelayVarSum: 9 * n, DelayVarCount: n},
			RTTVarMin: 0, RTTVarMax: 21,
		}
	}
	return out
}

// good is a direction that found its limit after about a second and held it.
func good(upstream bool) side {
	s := side{
		upstream: upstream, p: udpstp.Defaults, rttMin: 12, congested: true, congestedAt: 1200 * time.Millisecond,
		subs: subs(60, 99.1, 98.7, 99.3, 98.9, 99, 99.2, 98.8, 99.1, 99), host: traffic.HostWindow{Ticks: 1050}, dropsOK: !upstream,
	}
	if upstream {
		s.sender = udpstp.SenderStats{Offered: 131_000_000, Sent: 130_900_000}
		s.node = &protocol.UDPTest{Upstream: true, Received: 122_000_000, DroppedKnown: true}
	} else {
		s.node = &protocol.UDPTest{Offered: 131_000_000, Sent: 130_950_000}
	}
	return s
}

func newCheck(family string) result.Check {
	return result.Check{
		ID: ID, MethodVersion: MethodVersion, Params: Config{dirMB: 25_000}.checkParams(), Metrics: []result.Metric{},
		Path: result.Path{Node: "192.0.2.10:7445", Family: family, Protocol: "udp"},
		Node: &result.NodeReport{Label: "example", Version: "v0.0.0-golden"},
	}
}

func judged(family string, udpAnswers bool, sides ...side) result.Check {
	c := newCheck(family)
	evaluate(&c, Config{cpuMax: 0.9}, sides, udpAnswers)
	return c
}

// goldenRun is one check: a downstream test that found its limit and held it, and
// an upstream one whose first seconds ran on a burst allowance.
func goldenRun() result.Run {
	up := good(true)
	up.congestedAt, up.subs = 3200*time.Millisecond, subs(180, 301, 298, 140, 101, 99.5, 100.2, 99.8, 100.1, 100)
	c := judged("ipv4", true, good(false), up)
	c.ElapsedMs = 24_310
	return result.Run{
		Schema: result.Schema, Tool: result.Tool{Name: "connverifier", Version: "v0.0.0-golden", Go: "go1.27.0", OS: "linux", Arch: "amd64"},
		RunID: "golden", Started: t0, Ended: t0.Add(24_310 * time.Millisecond), ElapsedMs: 24_310,
		Checks: []result.Check{c},
	}
}

func TestResultGolden(t *testing.T) {
	run := goldenRun()
	outputs := map[string]func(*bytes.Buffer) error{
		"run.json": func(b *bytes.Buffer) error { return report.JSON(b, run) },
	}
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		outputs["run."+lang+".txt"] = func(b *bytes.Buffer) error { return report.Text(b, run, cat) }
	}
	for name, render := range outputs {
		t.Run(name, func(t *testing.T) {
			var got bytes.Buffer
			if err := render(&got); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", name)
			if *update {
				if err := os.WriteFile(path, got.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run with -update to create it)", err)
			}
			if !bytes.Equal(got.Bytes(), want) {
				t.Fatalf("%s differs from golden; run with -update after checking the change\n--- got ---\n%s", name, got.String())
			}
		})
	}
}

// The rows mirror the status rules of the method document.
func TestStatusRules(t *testing.T) {
	change := func(upstream bool, f func(*side)) side {
		s := good(upstream)
		f(&s)
		return s
	}
	silent := side{fail: failSetup}
	for _, tc := range []struct {
		name      string
		down, up  side
		status    result.Status
		inference string // one the result must carry
		warning   string
		lower     string // the direction whose capacity must be a lower bound
	}{
		{name: "1 neither direction got an answer", down: silent, up: side{upstream: true, fail: failActivation},
			status: result.Error, inference: "udp_load.inference.port_blocked"},
		{name: "1 the node refused both", down: side{fail: failRefused, code: 2}, up: side{upstream: true, fail: failRefused, code: 2}, status: result.Error},
		{name: "2 a test ended with two sub-intervals", down: change(false, func(s *side) { s.subs, s.ended = s.subs[:2], endQuiet }), up: good(true),
			status: result.Invalid, warning: "udp_load.warning.too_short"},
		{name: "3 one direction got no answer", down: good(false), up: side{upstream: true, fail: failSetup},
			status: result.Warn, warning: "udp_load.warning.no_answer.setup"},
		{name: "3 the search never found the limit", down: change(false, func(s *side) { s.congested = false }), up: good(true),
			status: result.Warn, inference: "udp_load.inference.no_congestion", lower: "download"},
		{name: "3 the best second did not hold", down: good(false), up: change(true, func(s *side) { s.subs = subs(300, 301, 100, 99, 101, 100, 100, 99, 100, 101) }),
			status: result.Warn, inference: "udp_load.inference.not_held"},
		{name: "3 congestion confirmed with two sub-intervals left", down: change(false, func(s *side) { s.congestedAt = 8100 * time.Millisecond }), up: good(true),
			status: result.Warn, inference: "udp_load.inference.late"},
		{name: "3 this host sent short of the rates", down: good(false), up: change(true, func(s *side) { s.sender.Sent = s.sender.Offered * 9 / 10 }),
			status: result.Warn, inference: "udp_load.inference.sender_limited.host", lower: "upload"},
		{name: "3 the node's system refused datagrams", down: change(false, func(s *side) { s.node.Refused = 2000 }), up: good(true),
			status: result.Warn, inference: "udp_load.inference.sender_limited.node", lower: "download"},
		{name: "3 this host dropped what it received", down: change(false, func(s *side) { s.drops = 500 }), up: good(true),
			status: result.Warn, inference: "udp_load.inference.receiver_limited.host", lower: "download"},
		{name: "3 the node's host dropped what it received", down: good(false), up: change(true, func(s *side) { s.node.Dropped = 500 }),
			status: result.Warn, inference: "udp_load.inference.receiver_limited.node", lower: "upload"},
		{name: "3 this host's timer ran late", down: change(false, func(s *side) { s.host.Late = 80 }), up: good(true),
			status: result.Warn, inference: "udp_load.inference.host_limited", lower: "download"},
		{name: "3 this host's processors were full", down: good(false), up: change(true, func(s *side) { s.host.CPU, s.host.CPUOK = 0.95, true }),
			status: result.Warn, inference: "udp_load.inference.host_limited", lower: "upload"},
		{name: "3 other traffic on this host", down: change(false, func(s *side) {
			s.host.TrafficOK, s.host.Own, s.host.Other = true, traffic.Bytes{Received: 1000}, traffic.Bytes{Received: 150}
		}), up: good(true), status: result.Warn, inference: "udp_load.inference.host_traffic", lower: "download"},
		{name: "3 the node's budget ran out", down: change(false, func(s *side) { s.node.Ended = protocol.UDPEndedBudget }), up: good(true),
			status: result.Warn, inference: "udp_load.inference.budget", lower: "download"},
		{name: "3 the budget ran out before the upstream test", down: change(false, func(s *side) { s.node.Ended = protocol.UDPEndedBudget }),
			up:     side{upstream: true, ended: endQuiet, node: &protocol.UDPTest{Upstream: true, Ended: protocol.UDPEndedBudget}},
			status: result.Warn, warning: "udp_load.warning.budget", lower: "download"},
		{name: "the budget covered neither test", down: side{node: &protocol.UDPTest{Ended: protocol.UDPEndedBudget}},
			up:     side{upstream: true, node: &protocol.UDPTest{Upstream: true, Ended: protocol.UDPEndedBudget}},
			status: result.Invalid, warning: "udp_load.warning.budget"},
		{name: "3 the node went silent after five sub-intervals", down: good(false), up: change(true, func(s *side) { s.subs, s.ended = s.subs[:5], endQuiet }),
			status: result.Warn, inference: "udp_load.inference.cut_short.quiet", lower: "upload"},
		{name: "3 the node changed the settings", down: change(false, func(s *side) { s.coerced = true }), up: good(true),
			status: result.Warn, inference: "udp_load.inference.params"},
		{name: "4 both directions found and held their limit", down: good(false), up: good(true), status: result.Pass},
		{name: "interrupted before the upstream test", down: good(false), up: side{upstream: true, notRun: true, ended: endInterrupted}, status: result.Warn},
		{name: "interrupted with nothing measured", down: change(false, func(s *side) { s.subs, s.ended = s.subs[:1], endInterrupted }),
			up: side{upstream: true, notRun: true}, status: result.Invalid, warning: "load.warning.interrupted"},
	} {
		c := judged("ipv4", true, tc.down, tc.up)
		if c.Status != tc.status {
			t.Errorf("%s: status %s, want %s (warnings %v, inferences %v)", tc.name, c.Status, tc.status, keys(c.Warnings), keys(c.Inferences))
		}
		if tc.inference != "" && !has(c.Inferences, tc.inference) {
			t.Errorf("%s: inferences %v lack %s", tc.name, keys(c.Inferences), tc.inference)
		}
		if tc.warning != "" && !has(c.Warnings, tc.warning) {
			t.Errorf("%s: warnings %v lack %s", tc.name, keys(c.Warnings), tc.warning)
		}
		for _, m := range c.Metrics {
			if m.ID == "download.capacity" || m.ID == "upload.capacity" {
				if want := m.ID == tc.lower+".capacity"; m.AtLeast != want {
					t.Errorf("%s: %s at least %v, want %v", tc.name, m.ID, m.AtLeast, want)
				}
			}
		}
	}
	if c := judged("ipv4", false, silent, side{upstream: true, fail: failSetup}); len(c.Inferences) != 0 {
		t.Errorf("no idle UDP answer, yet the port is blamed: %v", keys(c.Inferences))
	}
}

// The capacity is the best sub-interval's IP packets over its exact length; what
// held is the median of the sub-intervals that began after congestion was confirmed.
func TestCapacityAndHeld(t *testing.T) {
	s := good(false)
	s.subs = subs(50, 120, 80, 81, 79, 82, 80)
	s.subs[1].Micros = 1_200_000 // the same datagrams over a longer sub-interval: 100 Mbit/s
	s.subs[1].AccumMs, s.congestedAt = 2200, 2300*time.Millisecond
	for i := 2; i < len(s.subs); i++ {
		s.subs[i].AccumMs += 200
	}
	c := judged("ipv4", true, s, good(true))
	value := func(id string) float64 {
		i := slices.IndexFunc(c.Metrics, func(m result.Metric) bool { return m.ID == id })
		if i < 0 {
			t.Fatalf("no metric %s", id)
		}
		return *c.Metrics[i].Value
	}
	if got := value("download.capacity"); got != 100 {
		t.Errorf("capacity %v Mbit/s, want 100", got)
	}
	if got := value("download.capacity.at"); got != 1000 {
		t.Errorf("best sub-interval starts at %v ms, want 1000", got)
	}
	if got := value("download.capacity.held"); got != 80.5 { // median of 81, 79, 82, 80: those that began after 2.3 s
		t.Errorf("held %v Mbit/s, want 80.5", got)
	}
	if !has(c.Inferences, "udp_load.inference.not_held") {
		t.Errorf("inferences %v", keys(c.Inferences))
	}
}

// Every message any rule can produce resolves in every catalog; a missing key
// renders as itself and would show up here.
func TestTextHasNoRawKeys(t *testing.T) {
	all := func(s side) side {
		s.congested = false
		s.sender.Sent, s.host.Late, s.coerced, s.ended = s.sender.Offered/2, 500, true, endQuiet
		s.host.TrafficOK, s.host.Own, s.host.Other = true, traffic.Bytes{Received: 10, Sent: 10}, traffic.Bytes{Received: 9, Sent: 9}
		s.recvBufOK, s.recvBuf, s.drops = true, 200_000, 9_000
		if s.node != nil {
			s.node.Dropped, s.node.Sent, s.node.Ended = 9_000, s.node.Offered/2, ""
		}
		return s
	}
	ended := func(upstream bool, how string) side {
		s := good(upstream)
		s.ended = how
		return s
	}
	late := good(true)
	late.congestedAt = 9 * time.Second
	notHeld := good(false)
	notHeld.subs = subs(300, 100, 100, 100, 100)
	budget := good(false)
	budget.node.Ended = protocol.UDPEndedBudget
	checks := []result.Check{
		goldenRun().Checks[0],
		judged("ipv4", true, all(good(false)), all(good(true))),
		judged("ipv4", true, notHeld, late),
		judged("ipv4", true, budget, ended(true, endLate)),
		judged("ipv4", true, ended(false, endInterrupted), ended(true, endRate)),
		judged("ipv4", true, side{fail: failSetup}, side{upstream: true, fail: failSetup}),
		judged("ipv4", true, side{fail: failActivation}, side{upstream: true, fail: failRefused, code: 7}),
		judged("ipv4", true, side{fail: failRefused, code: 2}, side{upstream: true, fail: failSocket, err: errors.New("no buffer space")}),
		judged("ipv4", true, side{fail: failSocket, err: errors.New("x")}, good(true)),
		judged("ipv4", true, ended(false, endQuiet), side{upstream: true, fail: failActivation}),
		judged("ipv4", true, side{subs: subs(1), ended: endQuiet}, side{upstream: true, notRun: true}),
		judged("ipv4", true, good(false), side{upstream: true, node: &protocol.UDPTest{Upstream: true, Ended: protocol.UDPEndedBudget}}),
	}
	for _, m := range []struct {
		status result.Status
		key    string
		params map[string]any
	}{
		{result.Unsupported, "udp_load.unsupported.node_without_udp", nil},
		{result.Unsupported, "load.unsupported.node_without_load", nil},
		{result.Error, "udp_load.error.address", map[string]any{"error": "missing port"}},
		{result.Error, "load.error.refused_busy", map[string]any{"retry_after_ms": 30_000}},
		{result.Invalid, "load.warning.duration_not_granted", map[string]any{"granted_ms": 5_000}},
	} {
		c := newCheck("ipv4")
		c.Status = m.status
		if msg := (result.Message{Key: m.key, Params: m.params}); m.status == result.Error {
			c.Error = &msg
		} else {
			c.Warnings = append(c.Warnings, msg)
		}
		checks = append(checks, c)
	}

	run := result.Run{Checks: checks}
	rawKey := regexp.MustCompile(`\b(udp_load|load|session|metric|param|label|section|status|check|line|value|scope|phase)\.[A-Za-z_]`)
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := report.Text(&b, run, cat); err != nil {
			t.Fatal(err)
		}
		if m := rawKey.FindString(b.String()); m != "" {
			i := bytes.Index(b.Bytes(), []byte(m))
			t.Errorf("%s: raw key %q in the text: …%s…", lang, m, b.Bytes()[max(i-80, 0):min(i+120, b.Len())])
		}
	}
}
