package ndt7

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/probe/traffic"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/share"
)

var update = flag.Bool("update", false, "rewrite golden files")
var epoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func metric(t *testing.T, c result.Check, id string) result.Metric {
	t.Helper()
	for _, m := range c.Metrics {
		if m.ID == id {
			return m
		}
	}
	t.Fatalf("missing metric %s", id)
	return result.Metric{}
}

func hasMetric(c result.Check, id string) bool {
	return slices.ContainsFunc(c.Metrics, func(m result.Metric) bool { return m.ID == id })
}

func hasMessage(ms []result.Message, key string) bool {
	return slices.ContainsFunc(ms, func(m result.Message) bool { return m.Key == key })
}

type observations struct {
	pair        Pair
	down, up    traffic.HostWindow
	err         error
	interrupted bool
}

func goodRun() observations {
	down := Result{Handshake: epoch, ConnectRTT: 14 * time.Millisecond, First: time.Second, Last: 9 * time.Second,
		Bytes: 100_000_001, End: EndServer, UUID: "00000000-0000-4000-8000-000000000001"}
	down.LastMeasurement = decodeMeasurement([]byte(`{"Origin":"server","Test":"download","TCPInfo":{
		"ElapsedTime":10000000,"MinRTT":13000,"RTT":16000,"RTTVar":2000,"BytesSent":101000000,
		"BytesRetrans":1000000,"BytesAcked":100000000,"BytesReceived":0,"RWndLimited":2000000,
		"SndBufLimited":0,"BusyTime":9000000}}`))
	up := Result{Handshake: epoch.Add(10 * time.Second), ConnectRTT: 15 * time.Millisecond,
		Bytes: 60_000_000, End: EndServer, UUID: "00000000-0000-4000-8000-000000000002"}
	up.LastMeasurement = decodeMeasurement([]byte(`{"Origin":"server","TCPInfo":{
		"BytesReceived":50000000,"ElapsedTime":9500000,"MinRTT":14000,"RTT":17000}}`))
	return observations{
		pair: Pair{Target: Target{Hostname: "node.example", City: "Example City", Country: "ZZ"}, Download: down, Upload: up},
		down: traffic.HostWindow{Elapsed: 10 * time.Second, Ticks: 1000, Late: 50, CPUOK: true, CPU: .05, TrafficOK: true,
			Own: traffic.Bytes{Received: 100_000_000}, Other: traffic.Bytes{Received: 10_000_000, Sent: 20_000_000}},
		up: traffic.HostWindow{Elapsed: 10 * time.Second, Ticks: 1000, CPUOK: true, CPU: .05},
	}
}

func (o observations) check() result.Check {
	c := result.Check{ID: ID, MethodVersion: MethodVersion, Metrics: []result.Metric{},
		Path:   result.Path{Family: "ipv4", Protocol: "tcp"},
		Params: map[string]any{"source_class": "mlab", "phase_time_ms": maxDuration.Milliseconds(), "direction_bytes": int64(maxBytes), "flows": 1}}
	evaluate(&c, o.pair, o.down, o.up, .9, o.err, o.interrupted)
	return c
}

func goldenRun() result.Run {
	o := goodRun()
	o.pair.Download.LastMeasurement.TCPInfo.RWndLimited.Value = 2_500_000
	c := o.check()
	c.ElapsedMs = 20_310
	return result.Run{Schema: result.Schema, Tool: result.Tool{Name: "connverifier", Version: "v0.0.0-golden", Go: "go1.27.0", OS: "linux", Arch: "amd64"},
		RunID: "golden", Started: epoch, Ended: epoch.Add(20_310 * time.Millisecond), ElapsedMs: 20_310, Checks: []result.Check{c}}
}

func TestResultGolden(t *testing.T) {
	run := goldenRun()
	outputs := map[string]func(*bytes.Buffer) error{"run.json": func(b *bytes.Buffer) error { return report.JSON(b, run) }}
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
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, got.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Bytes(), want) {
				t.Fatalf("%s differs from golden\n%s", name, got.Bytes())
			}
		})
	}
}

type rule struct {
	name       string
	change     func(*observations)
	status     result.Status
	key, lower string
}

// The rows follow the status table in the method document, including its thresholds.
func statusRules() []rule {
	failed := Result{End: EndError, Err: errors.New("connection closed")}
	canceled := Result{End: EndCanceled, Err: context.Canceled}
	return []rule{
		{"interrupted before download goodput", func(o *observations) {
			o.pair.Download.Bytes, o.pair.Download.Last = 1, o.pair.Download.First
			o.pair.Download.End, o.pair.Download.Err = canceled.End, canceled.Err
			o.pair.Upload = canceled
		}, result.Invalid, "ndt7.warning.interrupted", ""},
		{"interrupted after download goodput", func(o *observations) { o.pair.Upload = canceled }, result.Warn, "ndt7.warning.interrupted", ""},
		{"context canceled after both transfers", func(o *observations) { o.interrupted = true }, result.Warn, "ndt7.warning.interrupted", ""},
		{"Locate 204", func(o *observations) { o.err = ErrNoCapacity }, result.Error, "ndt7.error.no_capacity", ""},
		{"Locate connection", func(o *observations) { o.err = locateError{errLocateDial} }, result.Error, "ndt7.error.locate_unreachable", ""},
		{"Locate response", func(o *observations) { o.err = locateError{errors.New("bad list")} }, result.Error, "ndt7.error.locate", ""},
		{"all refused", func(o *observations) {
			o.pair.Rejected, o.pair.firstRejection, o.err = 4, errors.New("first refusal"), errors.New("last refusal")
		}, result.Error, "ndt7.error.refused_many", ""},
		{"one candidate refused", func(o *observations) { o.pair.Rejected, o.err = 1, errors.New("refused") }, result.Error, "ndt7.error.refused", ""},
		{"both failed before data", func(o *observations) {
			o.pair.Download, o.pair.Upload = failed, failed
			o.pair.Upload.Err = errors.New("later error")
		}, result.Error, "ndt7.error.transfer", ""},
		{"both closed without payload", func(o *observations) {
			o.pair.Download, o.pair.Upload = Result{End: EndServer}, Result{End: EndServer}
		}, result.Error, "ndt7.error.no_data", ""},
		{"only download measured", func(o *observations) { o.pair.Upload = failed }, result.Warn, "ndt7.inference.failed", ""},
		{"only upload measured", func(o *observations) { o.pair.Download.Bytes = 0 }, result.Warn, "ndt7.inference.no_data", ""},
		{"missing server upload count", func(o *observations) { o.pair.Upload.LastMeasurement = nil }, result.Warn, "ndt7.inference.no_server_count", ""},
		{"lag over five percent", func(o *observations) { o.down.Late++ }, result.Warn, "ndt7.inference.host_lag", "download"},
		{"other download traffic over ten percent", func(o *observations) { o.down.Other.Received++ }, result.Warn, "ndt7.inference.host_traffic", "download"},
		{"other upload traffic over ten percent", func(o *observations) {
			o.up.TrafficOK, o.up.Own.Sent, o.up.Other.Sent = true, 100, 11
		}, result.Warn, "ndt7.inference.host_traffic", "upload"},
		{"byte limit", func(o *observations) { o.pair.Upload.End = EndBytes }, result.Warn, "ndt7.inference.byte_limit", "upload"},
		{"abnormal end under five seconds", func(o *observations) {
			o.pair.Download.Last, o.down.Elapsed = 2*time.Second, 5*time.Second-1
			o.pair.Download.End, o.pair.Download.Err = failed.End, failed.Err
		}, result.Warn, "ndt7.inference.cut_short", "download"},
		{"abnormal end at five seconds", func(o *observations) {
			o.pair.Download.Last, o.down.Elapsed = 2*time.Second, 5*time.Second
			o.pair.Download.End, o.pair.Download.Err = failed.End, failed.Err
		}, result.Warn, "ndt7.inference.failed", ""},
		{"interrupted download under five seconds", func(o *observations) {
			o.pair.Download.Last, o.down.Elapsed = 2*time.Second, 5*time.Second-1
			o.pair.Download.End, o.pair.Download.Err = canceled.End, canceled.Err
			o.pair.Upload = canceled
		}, result.Warn, "ndt7.inference.cut_short", "download"},
		{"interrupted upload under five seconds", func(o *observations) {
			o.up.Elapsed = 5*time.Second - 1
			o.pair.Upload.LastMeasurement.TCPInfo.ElapsedTime.Value = 4_000_000
			o.pair.Upload.End, o.pair.Upload.Err = canceled.End, canceled.Err
		}, result.Warn, "ndt7.inference.cut_short", "upload"},
		{"interrupted upload at five seconds", func(o *observations) {
			o.up.Elapsed = 5 * time.Second
			o.pair.Upload.LastMeasurement.TCPInfo.ElapsedTime.Value = 4_000_000
			o.pair.Upload.End, o.pair.Upload.Err = canceled.End, canceled.Err
		}, result.Warn, "ndt7.warning.interrupted", ""},
		{"receive window over twenty percent", func(o *observations) { o.pair.Download.LastMeasurement.TCPInfo.RWndLimited.Value++ }, result.Warn, "ndt7.inference.receive_window", "download"},
		{"send buffer over twenty percent", func(o *observations) { o.pair.Download.LastMeasurement.TCPInfo.SndBufLimited.Value = 2_000_001 }, result.Warn, "ndt7.inference.send_buffer", "download"},
		{"local handshake twice server minimum", func(o *observations) {
			o.pair.Download.ConnectRTT, o.pair.Upload.ConnectRTT = 26*time.Millisecond, 26*time.Millisecond
		}, result.Warn, "ndt7.inference.split_tcp", ""},
		{"one slow handshake", func(o *observations) { o.pair.Download.ConnectRTT = 50 * time.Millisecond }, result.Pass, "", ""},
		{"server minimum twice local handshake", func(o *observations) {
			o.pair.Download.LastMeasurement.TCPInfo.MinRTT.Value, o.pair.Upload.LastMeasurement.TCPInfo.MinRTT.Value = 30_000, 30_000
		}, result.Warn, "ndt7.inference.split_tcp", ""},
		{"RTT gap exactly ten ms", func(o *observations) {
			o.pair.Download.ConnectRTT, o.pair.Upload.ConnectRTT = 5*time.Millisecond, 5*time.Millisecond
			o.pair.Download.LastMeasurement.TCPInfo.MinRTT.Value, o.pair.Upload.LastMeasurement.TCPInfo.MinRTT.Value = 15_000, 15_000
		}, result.Pass, "", ""},
		{"RTT ratio below two", func(o *observations) {
			o.pair.Download.ConnectRTT, o.pair.Upload.ConnectRTT = 26*time.Millisecond-1, 26*time.Millisecond-1
		}, result.Pass, "", ""},
		{"CPU threshold", func(o *observations) { o.down.CPU = .9 }, result.Pass, "load.not_proven.host_cpu", ""},
		{"normal short transfer", func(o *observations) { o.pair.Download.Last, o.down.Elapsed = 2*time.Second, 3*time.Second }, result.Pass, "", ""},
		{"limits exactly met", func(o *observations) { o.pair.Download.End = EndDuration }, result.Pass, "", ""},
	}
}

func TestStatusRules(t *testing.T) {
	for _, tc := range statusRules() {
		t.Run(tc.name, func(t *testing.T) {
			o := goodRun()
			tc.change(&o)
			c := o.check()
			if c.Status != tc.status {
				t.Fatalf("status %s, want %s: %+v", c.Status, tc.status, c)
			}
			if tc.key != "" && !hasMessage(c.Inferences, tc.key) && !hasMessage(c.Warnings, tc.key) &&
				!hasMessage(c.NotProven, tc.key) && (c.Error == nil || c.Error.Key != tc.key) {
				t.Errorf("missing %s: %+v", tc.key, c)
			}
			if o.interrupted || o.pair.Download.End == EndCanceled || o.pair.Upload.End == EndCanceled {
				if !hasMessage(c.Warnings, "ndt7.warning.interrupted") {
					t.Error("missing interruption warning")
				}
			}
			if tc.key == "ndt7.inference.cut_short" {
				cause := o.pair.Download.Err
				if tc.lower == "upload" {
					cause = o.pair.Upload.Err
				}
				if len(c.Inferences) != 1 || c.Inferences[0].Params["cause"] != cause.Error() {
					t.Errorf("cut short cause: %v", c.Inferences)
				}
			}
			if tc.lower != "" {
				metric(t, c, tc.lower+".goodput")
			}
			for _, m := range c.Metrics {
				if m.AtLeast != (m.ID == tc.lower+".goodput") {
					t.Errorf("%s at_least = %v", m.ID, m.AtLeast)
				}
			}
			if tc.name == "both failed before data" && c.Error.Params["cause"] != o.pair.Download.Err.Error() {
				t.Errorf("missing first failure: %v", c.Error)
			}
		})
	}
}

func TestGoodputAndServerMetrics(t *testing.T) {
	o := goodRun()
	c := o.check()
	for id, want := range map[string]float64{
		"download.goodput": 100, "download.bytes": 100_000_001, "download.duration": 8000, "download.transfer.duration": 10000,
		"upload.goodput": 42.1053, "upload.bytes": 50_000_000, "upload.duration": 9500, "handshake.rtt.min": 14,
		"download.server.rtt.min": 13, "download.server.rtt": 16, "upload.server.rtt.min": 14,
		"download.server.retrans": .9901, "download.server.rwnd_limited": 20, "download.server.sndbuf_limited": 0, "download.server.busy": 90,
	} {
		m := metric(t, c, id)
		if m.Value == nil || *m.Value != want || m.Low != nil || m.High != nil {
			t.Errorf("%s = %+v, want %v without interval", id, m, want)
		}
	}
	if hasMetric(c, "upload.server.retrans") || c.Node.NDT7.Upload.BytesSent != nil || *c.Node.NDT7.Download.BytesReceived != 0 {
		t.Error("absent and zero server counters confused")
	}
	o.pair.Download.LastMeasurement.TCPInfo.ElapsedTime.Value = 0
	c = o.check()
	if hasMetric(c, "download.server.rwnd_limited") || c.Status != result.Pass {
		t.Errorf("zero TCP elapsed time used: %+v", c)
	}
}

func TestUploadMeasurementSelection(t *testing.T) {
	const count = `{"BytesReceived":25,"ElapsedTime":2}`
	for _, tc := range []struct {
		name, origin, test, tcp string
		wantMbps                float64 // Negative when upload goodput is unavailable.
	}{
		{"server", "server", "upload", count, 100},
		{"test omitted", "server", "", count, 100},
		{"origin omitted", "", "upload", count, 100},
		{"both omitted", "", "", count, 100},
		{"server zero bytes", "server", "upload", `{"BytesReceived":0,"ElapsedTime":2}`, 0},
		{"client", "client", "upload", count, -1},
		{"other direction", "server", "download", count, -1},
		{"missing bytes", "server", "upload", `{"ElapsedTime":2}`, -1},
		{"missing time", "server", "upload", `{"BytesReceived":25}`, -1},
		{"zero time", "server", "upload", `{"BytesReceived":25,"ElapsedTime":0}`, -1},
		{"at byte ceiling", "server", "upload", `{"BytesReceived":60665536,"ElapsedTime":8000000}`, 60.6655},
		{"one over ceiling", "server", "upload", `{"BytesReceived":60665537,"ElapsedTime":8000000}`, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := goodRun()
			u := &o.pair.Upload
			u.LastMeasurement = nil
			msg := `{"TCPInfo":` + tc.tcp
			if tc.origin != "" {
				msg += `,"Origin":"` + tc.origin + `"`
			}
			if tc.test != "" {
				msg += `,"Test":"` + tc.test + `"`
			}
			if err := u.readText(strings.NewReader(msg+"}"), true); err != nil {
				t.Fatal(err)
			}
			c := o.check()
			if tc.wantMbps < 0 {
				if c.Status != result.Warn || len(c.Inferences) != 1 || !hasMessage(c.Inferences, "ndt7.inference.no_server_count") ||
					hasMetric(c, "upload.goodput") || hasMetric(c, "upload.bytes") || hasMetric(c, "upload.duration") || !hasMetric(c, "upload.transfer.duration") {
					t.Errorf("unusable server report: %+v", c)
				}
				return
			}
			if m := metric(t, c, "upload.goodput"); c.Status != result.Pass || m.AtLeast || *m.Value != tc.wantMbps {
				t.Errorf("upload %+v, status %s; want %v Mbit/s", m, c.Status, tc.wantMbps)
			}
		})
	}
}

func TestTextHasNoRawKeys(t *testing.T) {
	raw := regexp.MustCompile(`\b(ndt7|summary|load|metric|param|class|scope|phase|node\.ndt7|section|status|check|line|value)\.[a-z_]|\{[a-z_.]+\}`)
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range statusRules() {
			o := goodRun()
			tc.change(&o)
			c := o.check()
			run := result.Run{Checks: []result.Check{c}}
			var b bytes.Buffer
			if err := report.Text(&b, run, cat); err != nil {
				t.Fatal(err)
			}
			if err := report.Summary(&b, run, cat); err != nil {
				t.Fatal(err)
			}
			if bad := raw.FindString(b.String()); bad != "" {
				t.Errorf("%s %s: unresolved %q", lang, tc.name, bad)
			}
			if tc.status == result.Warn {
				for _, m := range c.Inferences {
					if !cat.Has("summary.why." + m.Key) {
						t.Errorf("%s has no summary reason for %s", lang, m.Key)
					}
				}
			}
		}
	}
}

func TestResultShared(t *testing.T) {
	run := goldenRun()
	shared, err := share.Redact(run)
	if err != nil {
		t.Fatal(err)
	}
	c, local := shared.Checks[0], run.Checks[0]
	if c.Path.Node != "node-1" || c.Params["source_class"] != "mlab" || c.Params["city"] != share.Removed ||
		c.Params["country"] != share.Removed || c.Node.NDT7.Download.UUID != "" || c.Node.NDT7.Upload.UUID != "" ||
		*c.Node.NDT7.Download.BytesSent != *local.Node.NDT7.Download.BytesSent {
		t.Fatalf("shared check: %+v", c)
	}
	var b bytes.Buffer
	if err := report.JSON(&b, shared); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{local.Path.Node, "Example City", "ZZ", local.Node.NDT7.Download.UUID, local.Node.NDT7.Upload.UUID} {
		if strings.Contains(b.String(), secret) {
			t.Errorf("shared result contains %q", secret)
		}
	}
	for _, lang := range i18n.Supported {
		cat, _ := i18n.Load(lang)
		var public, private bytes.Buffer
		if err := report.Summary(&public, shared, cat); err != nil {
			t.Fatal(err)
		}
		if err := report.Summary(&private, run, cat); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(public.String(), share.Removed) || !strings.Contains(public.String(), "M-Lab") ||
			!strings.Contains(private.String(), "Example City") || !strings.Contains(public.String(), "≥ 100 Mbit/s") {
			t.Errorf("%s summary before/after sharing:\n%s\n%s", lang, private.String(), public.String())
		}
	}
}

func TestSignedURLErrors(t *testing.T) {
	endpoint := "wss://node.example" + downloadPath + "?" + signedQuery
	for _, err := range []error{
		&url.Error{Op: "Get", URL: endpoint, Err: errors.New("refused")},
		fmt.Errorf("server refused request %s", endpoint),
	} {
		if s := diagnostic(err); !strings.Contains(s, "refused") || strings.Contains(s, "?") || strings.Contains(s, "access_token") {
			t.Errorf("unsafe or empty diagnostic %q", s)
		}
	}
}

func TestMethodDocumentsNameTheVersions(t *testing.T) {
	doc := ID + ".md"
	for file, want := range map[string]string{
		doc:         fmt.Sprintf("Method version **%d**.", MethodVersion),
		"README.md": fmt.Sprintf("| `%s` | %d | [%s](%s) |", ID, MethodVersion, doc, doc),
	} {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "methods", file))
		if err != nil || !strings.Contains(string(b), want) {
			t.Errorf("%s missing %q: %v", file, want, err)
		}
	}
}
