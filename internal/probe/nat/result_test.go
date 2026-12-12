package nat

import (
	"bytes"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

var update = flag.Bool("update", false, "rewrite the golden files under testdata/")

// goldenRun is a home line on PPPoE behind a router that keeps outside ports but
// filters by address and port, to a node with a second address; inbound on IPv4.
func goldenRun() result.Run {
	p := testPath("ipv4", true, true)
	p.grant.MSS = 1452
	p.observed = netip.MustParseAddrPort("203.0.113.5:40200")
	pm := newCheck(PMTUID, p.main.String(), "tokyo-test")
	finishPMTU(&pm, p, direction{s: search{Lo: 1492, Hi: 1493}, ok: true, visible: true, tooBig: 2, icmpMTU: 1492},
		direction{s: search{Lo: 1492, Hi: 1493}, ok: true, visible: true, tooBig: 1, icmpMTU: 1492}, 1500)
	const ext = "203.0.113.5"
	nt := newCheck(NATID, p.main.String(), "tokyo-test")
	preserved := true
	finishNAT(&nt, p, []seen{
		mapped("192.168.1.7:51000", ext+":51000", ext+":51000", ext+":51000"),
		mapped("192.168.1.7:51001", ext+":51001", ext+":51001", ext+":51001"),
	}, [3]int{3, 0, 0}, &preserved)
	in := newCheck(InboundID, p.main.String(), "tokyo-test")
	finishInbound(&in, p, 40001, protocol.CallbackResponse{TCP: protocol.CallbackTimeout, UDP: 3}, nil, &arrivals{})
	checks := []result.Check{pm, nt, in}
	for i := range checks {
		checks[i].ElapsedMs = 21000
		checks[i].Node.Version = "v0.0.0-test"
	}
	started := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return result.Run{
		Schema:    result.Schema,
		Tool:      result.Tool{Name: "connverifier", Version: "v0.0.0-test", Go: "go1.x", OS: "linux", Arch: "amd64"},
		RunID:     "TESTRUNID",
		Started:   started,
		Ended:     started.Add(21 * time.Second),
		ElapsedMs: 21000,
		Checks:    checks,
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
			if strings.HasSuffix(name, ".txt") && (strings.ContainsAny(got.String(), "{}") || strings.Contains(got.String(), "metric.") || strings.Contains(got.String(), "param.")) {
				t.Errorf("unresolved text:\n%s", got.String())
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

// Every message a rule can produce resolves in every catalog: a missing key
// renders as itself.
func TestEveryMessageResolves(t *testing.T) {
	var msgs []result.Message
	for _, k := range []string{"any", "independent_peers", "relay", "unknown"} {
		msgs = append(msgs, msg("nat.inference.p2p."+k, nil))
	}
	for _, k := range []string{"independent", "port_dependent", "address_dependent", "not_by_port", "unknown"} {
		msgs = append(msgs, msg("nat.inference.mapping."+k, nil))
	}
	for _, k := range []string{"open", "address", "not_by_port", "port"} {
		msgs = append(msgs, msg("nat.inference.filtering."+k, nil))
	}
	for _, k := range []string{"no_port", "port_unanswered", "no_address", "address_unanswered", "filtering"} {
		msgs = append(msgs, msg("nat.not_proven."+k, nil))
	}
	for _, k := range []string{"nat.unsupported.invite_without_udp", "nat.unsupported.node", "nat.warning.unanswered", "nat.warning.unstable",
		"pmtu.warning.unanswered", "inbound.inference.exposed"} {
		msgs = append(msgs, msg(k, nil))
	}
	dirKeys := []string{"pmtu.warning.unstable", "pmtu.warning.black_hole", "pmtu.warning.quic", "pmtu.warning.ipv6_minimum",
		"pmtu.inference.notified", "pmtu.not_proven.unanswered", "pmtu.not_proven.search", "pmtu.not_proven.icmp"}
	for _, k := range dirKeys {
		msgs = append(msgs, msg(k, map[string]any{"direction": "from_node", "size": 1400, "need": 1228}))
	}
	msgs = append(msgs,
		msg("pmtu.inference.mss_clamped", map[string]any{"sent": 1460, "seen": 1452}),
		msg("pmtu.error.socket", map[string]any{"error": "x"}), msg("nat.error.socket", map[string]any{"error": "x"}),
		msg("inbound.error.listen", map[string]any{"error": "x"}), msg("inbound.warning.no_callback", map[string]any{"error": "x"}))
	for _, k := range []string{"reached", "blocked_nat", "blocked", "answered_elsewhere"} {
		msgs = append(msgs, msg("inbound.inference."+k, map[string]any{"protocol": "TCP", "port": 40001}))
	}
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range msgs {
			if text := report.Message(cat, m); text == m.Key || strings.ContainsAny(text, "{}") {
				t.Errorf("%s: %s renders as %q", lang, m.Key, text)
			}
		}
	}
}
