package extern

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/share"
)

var update = flag.Bool("update", false, "rewrite golden files")

func TestResultGolden(t *testing.T) {
	fakeTools(t)
	for _, id := range []string{OoklaID, Iperf3ID} {
		t.Run(id, func(t *testing.T) {
			c, err := runFixture(t.Context(), id)
			if err != nil || c.Status != result.Pass || c.MethodVersion != MethodVersion {
				t.Fatalf("check: %+v, %v", c, err)
			}
			c.ElapsedMs = 20250
			start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			run := result.Run{Schema: result.Schema, Tool: result.Tool{Name: "connverifier", Version: "v0.0.0-golden", Go: "go1.27.0", OS: "linux", Arch: "amd64"},
				RunID: "golden", Started: start, Ended: start.Add(20250 * time.Millisecond), ElapsedMs: c.ElapsedMs, Checks: []result.Check{c}}
			var b bytes.Buffer
			if err := report.JSON(&b, run); err != nil {
				t.Fatal(err)
			}
			compare(t, id, "run.json", b.Bytes())
			for _, s := range []string{"192.0.2.200", "63480", "63482", "203.0.113.7", "Example ISP", "eth0", "00:00:5E", "speedtest.example", "198.51.100.30"} {
				if strings.Contains(b.String(), s) {
					t.Errorf("private tool output in local result: %s", s)
				}
			}
			read, err := report.Parse(&b)
			if err != nil {
				t.Fatal(err)
			}
			for _, lang := range i18n.Supported {
				cat, _ := i18n.Load(lang)
				for _, r := range []result.Run{run, read} {
					b.Reset()
					if err := report.Text(&b, r, cat); err != nil {
						t.Fatal(err)
					}
					for _, raw := range []string{"{", "}", "metric.", "param.", "check.", "note."} {
						if strings.Contains(b.String(), raw) {
							t.Errorf("unrendered %s in %s", raw, &b)
						}
					}
					compare(t, id, "run."+lang+".txt", b.Bytes())
				}
			}
			shared, err := share.Redact(run)
			if err != nil {
				t.Fatal(err)
			}
			public := shared.Checks[0]
			if public.Path.Node != "node-1" || public.Params["tool"] != c.Params["tool"] || public.Params["tool_version"] != c.Params["tool_version"] {
				t.Errorf("shared path or tool identity: %+v", public)
			}
			b.Reset()
			if err := report.JSON(&b, shared); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"server_name", "server_location", "server_country", "result_url"} {
				if s, ok := c.Params[key].(string); ok && (public.Params[key] != share.Removed || strings.Contains(b.String(), s)) {
					t.Errorf("%s survived sharing", key)
				}
			}
			if strings.Contains(b.String(), c.Path.Node) {
				t.Error("shared result contains the server address")
			}
		})
	}
}

func compare(t *testing.T, id, name string, got []byte) {
	t.Helper()
	dir := filepath.Join("testdata", id)
	path := filepath.Join(dir, name)
	if *update {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%s: %v\n%s", path, err, got)
	}
}

func TestOptionalMeasurements(t *testing.T) {
	r, err := parseOokla([]byte(`{"type":"result","interface":{"externalIp":"2001:db8::2"},"download":{"latency":{"iqm":0}},"upload":{"latency":{"iqm":12.75}}}`))
	if err != nil {
		t.Fatal(err)
	}
	c := result.Check{Params: map[string]any{}}
	r.record(&c)
	if c.Path.Family != "ipv6" || len(c.Metrics) != 2 || c.Metrics[0].ID != "download.latency.iqm" || *c.Metrics[0].Value != 0 ||
		c.Metrics[1].ID != "upload.latency.iqm" || *c.Metrics[1].Value != 12.75 {
		t.Fatalf("optional Ookla metrics: %+v", c)
	}
	i, err := parseIperf3([]byte(`{"end":{"sum_sent":{"retransmits":0},"cpu_utilization_percent":{"remote_total":25}}}`))
	if err != nil {
		t.Fatal(err)
	}
	c = result.Check{}
	i.record(&c, "upload")
	if len(c.Metrics) != 2 || c.Metrics[0].ID != "upload.retransmits" || *c.Metrics[0].Value != 0 ||
		c.Metrics[1].ID != "upload.cpu.remote" || *c.Metrics[1].Value != 25 {
		t.Fatalf("optional iperf3 metrics: %+v", c.Metrics)
	}
}

func TestInvalidResults(t *testing.T) {
	for _, s := range []string{"null", "{}", `{"type":"log"}`, `{"type":"result","ping":{"latency":-0.01}}`,
		`{"type":"result","download":{"bandwidth":1e999}}`, `{"type":"result","packetLoss":"NaN"}`, `{"type":"result"}!`} {
		if _, err := parseOokla([]byte(s)); err == nil {
			t.Errorf("accepted Ookla output %s", s)
		}
	}
	for _, s := range []string{"null", "{}", `{"end":{}}`, `{"end":{"sum_received":{"bits_per_second":-1}}}`,
		`{"end":{"sum_sent":{"retransmits":-1}}}`, `{"end":{"cpu_utilization_percent":{"host_total":1e999}}}`, `{"end":{"sum_sent":{}}} {}`} {
		if _, err := parseIperf3([]byte(s)); err == nil {
			t.Errorf("accepted iperf3 output %s", s)
		}
	}
}

func seed(f *testing.F, file string) {
	f.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
}

func FuzzParseOokla(f *testing.F) {
	seed(f, "ookla-1.0-sample.json")
	f.Add([]byte("{\"type\":\"log\"}\n{\"type\":\"result\",\"download\":{\"latency\":{\"iqm\":10}}}"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := parseOokla(b); err == nil {
			c := result.Check{Params: map[string]any{}}
			r.record(&c)
			if _, err := json.Marshal(c); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func FuzzParseIperf3(f *testing.F) {
	for _, file := range []string{"iperf3-up.json", "iperf3-down.json", "iperf3-busy.json", "iperf3-refused.json"} {
		seed(f, file)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := parseIperf3(b); err == nil {
			var c result.Check
			r.record(&c, "upload")
			if _, err := json.Marshal(c); err != nil {
				t.Fatal(err)
			}
		}
	})
}
