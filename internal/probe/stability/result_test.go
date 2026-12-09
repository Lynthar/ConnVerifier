package stability

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

var update = flag.Bool("update", false, "rewrite the golden files under testdata/")

func TestResultGolden(t *testing.T) {
	tl := timeline{baselineSpan: 2 * time.Minute}
	for i := range 23 {
		switch i {
		case 12:
			tl.point(result.Event{At: at(125), Kind: address, Params: map[string]any{"from": "198.51.100.4", "to": "198.51.100.9"}})
		case 15:
			tl.point(result.Event{At: at(159), Kind: route, Params: map[string]any{"from": "eth0 192.0.2.20", "to": "eth1 192.0.2.21"}})
		case 16:
			tl.point(result.Event{At: at(167), Kind: drop, Params: map[string]any{"bucket": "node_closed", "reason": "replaced"}})
		}
		n, ms := 50, 12
		switch i {
		case 12, 13:
			n = 45
		case 16, 17, 18:
			n = 0
		case 21, 22:
			ms = 80
		}
		tl.observe(sample(i, 50, n, ms))
	}
	tl.finish(at(230))
	c := result.Check{ID: ID, MethodVersion: MethodVersion, Path: result.Path{Node: "192.0.2.10:7443", Family: "ipv4", Protocol: "tcp+udp"},
		Params: map[string]any{"duration_ms": 230000, "rate_per_s": 5, "reply_wait_ms": 2000, "heartbeat_ms": 30000, "window_ms": 10000},
		Node:   &result.NodeReport{Label: "tokyo-test", Version: "v0.0.0-test", ObservedAddr: "198.51.100.4:51234"}}
	tl.check(&c, 230*time.Second, 1)
	run := result.Run{Schema: result.Schema, Tool: result.Tool{Name: "connverifier", Version: "v0.0.0-test", Go: "go1.x", OS: "linux", Arch: "amd64"},
		RunID: "TESTRUNID", Started: epoch, Ended: at(230), ElapsedMs: c.ElapsedMs, Checks: []result.Check{c}}
	var json bytes.Buffer
	if err := report.JSON(&json, run); err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "run.json", json.Bytes())
	replay, err := report.Parse(bytes.NewReader(json.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		var detail, again bytes.Buffer
		if err := report.Text(&detail, run, cat); err != nil {
			t.Fatal(err)
		}
		if err := report.Text(&again, replay, cat); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(detail.Bytes(), again.Bytes()) {
			t.Fatal("replayed detail differs")
		}
		checkGolden(t, "run."+lang+".txt", detail.Bytes())
		view := report.NewSummaryView(replay, cat)
		if len(view.Checks[0].Events) != 6 {
			t.Fatalf("summary events: %v", view.Checks[0].Events)
		}
		for _, line := range view.Checks[0].Events {
			if !bytes.Contains(detail.Bytes(), []byte(line)) {
				t.Errorf("detail missing summary event %q", line)
			}
		}
	}
}

func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, got) {
		t.Fatalf("%s differs from the golden file\n%s", name, got)
	}
}
