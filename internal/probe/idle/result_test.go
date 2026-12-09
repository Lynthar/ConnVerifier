package idle

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

var update = flag.Bool("update", false, "rewrite the golden files under testdata/")

func TestResultGolden(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	sess := &nodeclient.Session{Addr: "192.0.2.10:7443"}
	sess.Resp.Node.Version = "v0.0.0-test"
	tcp := newCheck(TCPID, "tcp", "ipv4", sess, "tokyo-test")
	udp := newCheck(UDPID, "udp", "ipv4", sess, "tokyo-test")
	finishCheck(&tcp, syntheticRungs(survived, survived, reset), "")
	finishCheck(&udp, syntheticRungs(survived, survived, nodeNotSent, survived), "")
	tcp.ElapsedMs, udp.ElapsedMs = 79012, 79012
	run := result.Run{
		Schema: result.Schema, Tool: result.Tool{Name: "connverifier", Version: "v0.0.0-test", Go: "go1.x", OS: "linux", Arch: "amd64"},
		RunID: "TESTRUNID", Started: start, Ended: start.Add(79012 * time.Millisecond), ElapsedMs: 79012,
		Checks: []result.Check{tcp, udp},
	}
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
				t.Fatal(err)
			}
			if !bytes.Equal(got.Bytes(), want) {
				t.Fatalf("%s differs from the golden file\n%s", name, got.String())
			}
		})
	}
}
