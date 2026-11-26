package ports

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

var update = flag.Bool("update", false, "rewrite golden files")

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// goldenScan is a made-up scan of every port: a few blocked the usual ways.
func goldenScan(ends map[uint16]class) scanResult {
	r := scanResult{best: new([65536]class), tested: portsFrom(1, 65535), passes: 3, pauses: 1,
		controlSent: 1200, controlLost: 3, rate: 200, states: 2000, otherSrc: 2}
	r.tested = slicesWithout(r.tested, 22, 7443, 7444, 7445)
	r.tries = new([65536]uint8)
	for _, p := range r.tested {
		r.best[p] = open
		r.attempted.add(p)
		r.tries[p] = 1
	}
	for p, c := range ends {
		r.best[p] = c
	}
	for i := range 1197 {
		r.controlRTT = append(r.controlRTT, 31*time.Millisecond+time.Duration(i%9)*time.Millisecond)
	}
	return r
}

func slicesWithout(ps []uint16, drop ...uint16) []uint16 {
	var out []uint16
	for _, p := range ps {
		keep := true
		for _, d := range drop {
			keep = keep && p != d
		}
		if keep {
			out = append(out, p)
		}
	}
	return out
}

func goldenRun() result.Run {
	cfg := Config{rate: 400, states: 4000}
	grant := &result.Grant{Connections: 1, DialRate: 1, DurationS: 86400, IdleTimeoutS: 1, PortRate: 402}
	tcp := newCheck(TCPID, cfg, "192.0.2.10:7443", "tokyo-test")
	tcp.Params["control_port"] = 7445
	tcp.Node.Version, tcp.Node.Granted = "v0.0.0-golden", grant
	blocked := map[uint16]class{25: noAnswer, 135: refused, 136: refused, 137: refused, 138: refused, 139: refused, 445: refused, 80: intercepted, 8080: rewritten}
	finish(&tcp, goldenScan(blocked), nil, []uint16{22, 7443, 7445}, true, false)
	tcp.ElapsedMs = 171_204

	udp := newCheck(UDPID, cfg, "192.0.2.10:7443", "tokyo-test")
	udp.Params["control_port"] = 7445
	udp.Node.Version, udp.Node.Granted = "v0.0.0-golden", grant
	r := goldenScan(map[uint16]class{1900: noAnswer, 123: noAnswer, 53: intercepted, 5060: noAnswer})
	r.otherSrc = 0
	seen := make([]byte, 16384)
	seen[123/8] |= 0x80 >> (123 % 8)
	seen[8192+5060/8] |= 0x80 >> (5060 % 8)
	finish(&udp, r, seen, []uint16{22, 7443, 7444, 7445}, true, false)
	udp.ElapsedMs = 1_012_377
	return result.Run{
		Schema: result.Schema, Tool: result.Tool{Name: "connverifier", Version: "v0.0.0-golden", Go: "go1.27.0", OS: "linux", Arch: "amd64"},
		RunID: "golden", Started: t0, Ended: t0.Add(1_183_581 * time.Millisecond), ElapsedMs: 1_183_581,
		Checks: []result.Check{tcp, udp},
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

// Every message any rule can produce resolves in every catalog; a missing key
// renders as itself and would show up here.
func TestTextHasNoRawKeys(t *testing.T) {
	cfg := Config{rate: 400, states: 4000}
	var checks []result.Check
	add := func(id string, f func(*result.Check)) {
		c := newCheck(id, cfg, "192.0.2.10:7443", "test")
		f(&c)
		checks = append(checks, c)
	}
	every := map[uint16]class{1: noAnswer, 2: refused, 3: intercepted, 4: rewritten, 5: untried}
	add(TCPID, func(c *result.Check) {
		r := syntheticScan(every)
		r.local.add(5)
		r.localErr = "permission denied"
		r.otherSrc = 1
		for p := uint16(10); p < 150; p++ {
			r.tries[p] = 2 // lost once: enough loss for the false-bound note
		}
		finish(c, r, nil, []uint16{22}, false, true)
	})
	add(TCPID, func(c *result.Check) {
		r := syntheticScan(nil)
		for _, p := range r.tested {
			r.best[p] = refused
		}
		finish(c, r, nil, nil, true, false)
	})
	add(UDPID, func(c *result.Check) {
		finish(c, syntheticScan(map[uint16]class{1: noAnswer, 3: intercepted, 4: rewritten}), nil, nil, true, false)
	})
	add(UDPID, func(c *result.Check) {
		seen := make([]byte, 16384)
		seen[0] = 0x20
		seen[8192] = 0x10
		finish(c, syntheticScan(map[uint16]class{2: noAnswer, 3: noAnswer, 4: noAnswer}), seen, nil, true, false)
	})
	add(TCPID, func(c *result.Check) {
		r := syntheticScan(nil)
		r.aborted, r.pauses = true, 5
		finish(c, r, nil, nil, true, false)
	})
	add(TCPID, func(c *result.Check) { controlFailed(c, initialControls, tcpDialTimeout) })
	add(UDPID, func(c *result.Check) {
		c.Status = result.Error
		c.Error = &result.Message{Key: "udp_ports.error.no_socket", Params: map[string]any{"error": errors.New("x").Error()}}
	})
	add(TCPID, func(c *result.Check) {
		c.Status = result.Unsupported
		c.Warnings = append(c.Warnings, msg("ports.unsupported.node", nil))
	})
	add(TCPID, func(c *result.Check) {
		c.Status = result.Invalid
		c.Warnings = append(c.Warnings, msg("ports.warning.fd_limit", map[string]any{"rate": 12}))
	})
	run := result.Run{Checks: checks}
	rawKey := regexp.MustCompile(`\b(ports|tcp_ports|udp_ports|metric|param|label|section|status|check|line|value|scope|node)\.[A-Za-z_]`)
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
			t.Errorf("%s text contains raw key %q", lang, m)
		}
		for _, raw := range []string{"[[", "map["} {
			if bytes.Contains(b.Bytes(), []byte(raw)) {
				t.Errorf("%s text shows %q", lang, raw)
			}
		}
		for _, key := range []string{"ports.notice", "ports.progress", "ports.progress.paused"} {
			if !cat.Has(key) {
				t.Errorf("%s lacks %s", lang, key)
			}
		}
	}
}
