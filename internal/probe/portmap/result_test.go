package portmap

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
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

var update = flag.Bool("update", false, "rewrite the golden files under testdata/")

// goldenRun is a home router that answers UPnP and NAT-PMP from behind a
// provider's carrier-grade NAT.
func goldenRun() result.Run {
	c := result.Check{ID: ID, MethodVersion: MethodVersion, Path: result.Path{Family: "ipv4", Protocol: "udp+tcp"},
		Params: map[string]any{"gateway_class": "private"}, Metrics: []result.Metric{}, ElapsedMs: 1300}
	finish(&c, asked{natpmp: answered, pcp: silent, upnp: answered, ext: netip.MustParseAddr("100.64.7.9")},
		netip.MustParseAddr("203.0.113.5"))
	started := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return result.Run{
		Schema: result.Schema, RunID: "TESTRUNID", Started: started, Ended: started.Add(1300 * time.Millisecond), ElapsedMs: 1300,
		Tool:   result.Tool{Name: "connverifier", Version: "v0.0.0-test", Go: "go1.x", OS: "linux", Arch: "amd64"},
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
			if text := got.String(); strings.HasSuffix(name, ".txt") && (strings.ContainsAny(text, "{}") || strings.Contains(text, "param.") || strings.Contains(text, "portmap.")) {
				t.Errorf("unresolved text:\n%s", text)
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

func TestEveryMessageResolves(t *testing.T) {
	msgs := []result.Message{
		msg("portmap.inference.on", map[string]any{"protocols": "NAT-PMP / UPnP"}),
		msg("portmap.inference.last_nat", nil), msg("portmap.warning.other_address", nil),
		msg("portmap.warning.nat_beyond", nil),
		msg("portmap.unsupported.none", nil), msg("portmap.unsupported.no_address", nil), msg("portmap.not_proven.no_node", nil),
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
