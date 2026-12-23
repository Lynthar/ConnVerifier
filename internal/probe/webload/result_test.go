package webload

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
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

type observations struct {
	m         method
	down, up  direction
	discovery *result.Message
	cause     error
}

func measured(m method) observations {
	makeDir := func(n int, upload bool) direction {
		d := direction{flows: make([]flow, n), host: traffic.HostWindow{Elapsed: 10 * time.Second, Ticks: 1000, Late: 50, CPU: .05, CPUOK: true, TrafficOK: true,
			Own: traffic.Bytes{Received: 1000, Sent: 1000}, Other: traffic.Bytes{Received: 100, Sent: 100}}}
		start := epoch
		if upload {
			start = start.Add(10 * time.Second)
		}
		for i := range d.flows {
			f := &d.flows[i]
			f.opened, f.last, f.handshake = true, start.Add(8*time.Second), 15*time.Millisecond
			f.first.Store(&start)
			f.bytes.Store(25 * mb)
			if upload {
				f.bytes.Store(10 * mb)
			}
			if m.id == CloudflareID {
				f.server = cfL4{minRTT: 16 * time.Millisecond, hasRTT: true, sent: 100, retrans: 1}
				f.place = location{colo: "EXA", city: "Example City", country: "ZZ"}
			}
		}
		return d
	}
	return observations{m: m, down: makeDir(m.down, false), up: makeDir(m.up, true)}
}

func (o observations) check() result.Check {
	c := result.Check{ID: o.m.id, MethodVersion: MethodVersion, Metrics: []result.Metric{},
		Path:   result.Path{Node: "node.example", Family: "ipv4", Protocol: "tcp"},
		Params: map[string]any{"source_class": "cloudflare", "flows_down": o.m.down, "flows_up": o.m.up, "phase_time_ms": 10000}}
	if o.m.id == LibreSpeedID {
		c.Params["source_class"] = "librespeed_public"
		c.Params["server_name"] = "Example Server"
		c.Params["sponsor"] = "Example Sponsor"
	}
	evaluate(&c, o.down, o.up, o.discovery, o.cause, .90)
	return c
}

func failFlows(d *direction, elapsed time.Duration, err error) {
	d.host.Elapsed = elapsed
	for i := range d.flows {
		d.flows[i].err = err
		d.flows[i].failedAt = epoch.Add(elapsed)
	}
}

// Rows follow the two method documents. A lower bound applies to one direction.
func TestStatusRules(t *testing.T) {
	for _, m := range []method{cloudflare, librespeed} {
		type row struct {
			name       string
			change     func(*observations)
			status     result.Status
			key, lower string
		}
		rows := []row{
			{"interrupted in discovery", func(o *observations) {
				o.down, o.up = direction{}, direction{}
				o.discovery = &result.Message{Key: "webload.error.no_data"}
				o.cause = context.Canceled
			}, result.Invalid, "webload.warning.interrupted", ""},
			{"interrupted before download data", func(o *observations) { o.down, o.up = direction{}, direction{}; o.cause = context.Canceled }, result.Invalid, "webload.warning.interrupted", ""},
			{"interrupted after download", func(o *observations) { o.up = direction{}; o.cause = context.Canceled }, result.Warn, "webload.warning.interrupted", ""},
			{"neither direction measured", func(o *observations) {
				o.down.flows = []flow{{err: httpStatus(400), failedAt: epoch}}
				o.up.flows = []flow{{err: httpStatus(413), failedAt: epoch.Add(time.Second)}}
			}, result.Error, "webload.error.transfer", ""},
			{"no timed data or error", func(o *observations) { o.down.flows, o.up.flows = []flow{{opened: true}}, []flow{{opened: true}} }, result.Error, "webload.error.no_data", ""},
			{"no download rate", func(o *observations) {
				for i := range o.down.flows {
					o.down.flows[i].last = *o.down.flows[i].first.Load()
				}
			}, result.Warn, "webload.inference.no_download", ""},
			{"no completed upload", func(o *observations) {
				for i := range o.up.flows {
					o.up.flows[i].bytes.Store(0)
					o.up.flows[i].last = time.Time{}
				}
			}, result.Warn, "webload.inference.no_upload", ""},
			{"request failed after five seconds", func(o *observations) { failFlows(&o.up, 5*time.Second, httpStatus(500)) }, result.Warn, "webload.inference.failed", ""},
			{"early failure", func(o *observations) { failFlows(&o.down, 5*time.Second-1, httpStatus(500)) }, result.Warn, "webload.inference.cut_short", "download"},
			{"early interruption", func(o *observations) { failFlows(&o.up, 4*time.Second, context.Canceled); o.cause = context.Canceled }, result.Warn, "webload.inference.cut_short", "upload"},
			{"too few flows", func(o *observations) { o.up.flows[0] = flow{err: httpStatus(500), failedAt: epoch} }, result.Warn, "webload.inference.flows", "upload"},
			{"more than five percent late", func(o *observations) { o.down.host.Late++ }, result.Warn, "webload.inference.host_lag", "download"},
			{"more than ten percent other traffic", func(o *observations) { o.up.host.Other.Sent++ }, result.Warn, "webload.inference.host_traffic", "upload"},
			{"thresholds exactly met", func(*observations) {}, result.Pass, "", ""},
			{"busy CPU", func(o *observations) { o.down.host.CPU = .9 }, result.Pass, "load.not_proven.host_cpu", ""},
			{"missing traffic counters", func(o *observations) { o.up.host.TrafficOK = false }, result.Pass, "webload.note.traffic_unknown", ""},
		}
		if m.id == CloudflareID {
			serverRTT := func(rtt time.Duration) func(*observations) {
				return func(o *observations) {
					for _, d := range []direction{o.down, o.up} {
						for i := range d.flows {
							d.flows[i].server.minRTT = rtt
						}
					}
				}
			}
			rows = append(rows, row{"family lookup", func(o *observations) { o.discovery = failed("cloudflare.error.discovery", httpStatus(500)) }, result.Error, "cloudflare.error.discovery", ""})
			for _, code := range []int{401, 403, 408, 413, 429} {
				rows = append(rows, row{fmt.Sprint(code), func(o *observations) { o.cause = httpStatus(code) }, result.Error, fmt.Sprintf("cloudflare.error.%d", code), ""})
			}
			rows = append(rows,
				row{"twice the handshake RTT", serverRTT(30 * time.Millisecond), result.Warn, "cloudflare.inference.split_tcp", ""},
				row{"RTT gap exactly ten ms", func(o *observations) {
					o.down.flows[0].handshake = 6 * time.Millisecond
				}, result.Pass, "", ""},
				row{"RTT ratio below two", serverRTT(30*time.Millisecond - time.Microsecond), result.Pass, "", ""},
				row{"no cfL4", func(o *observations) {
					for _, d := range []direction{o.down, o.up} {
						for i := range d.flows {
							d.flows[i].server = cfL4{}
						}
					}
				}, result.Pass, "", ""})
		} else {
			for _, key := range []string{"librespeed.error.list", "librespeed.error.list_size", "librespeed.error.list_json", "librespeed.error.no_address", "librespeed.error.no_server", "librespeed.error.backend"} {
				rows = append(rows, row{key, func(o *observations) { o.discovery = &result.Message{Key: key} }, result.Error, key, ""})
			}
			rows = append(rows, row{"upload too large", func(o *observations) { o.up.flows[0].err = httpStatus(413) }, result.Warn, "librespeed.inference.upload_size", ""})
		}
		for _, r := range rows {
			t.Run(m.id+"/"+r.name, func(t *testing.T) {
				o := measured(m)
				r.change(&o)
				c := o.check()
				if c.Status != r.status {
					t.Fatalf("status %s want %s: %+v", c.Status, r.status, c)
				}
				if c.Status == result.Error && len(c.Inferences) > 0 {
					t.Errorf("inferences on ERROR: %+v", c.Inferences)
				}
				if r.key != "" && !has(c.Inferences, r.key) && !has(c.NotProven, r.key) && !has(c.Warnings, r.key) && (c.Error == nil || c.Error.Key != r.key) {
					t.Errorf("missing %s: %+v", r.key, c)
				}
				if c.Error != nil && c.Error.Key == "webload.error.transfer" && !strings.Contains(c.Error.Params["cause"].(string), "400") {
					t.Error("lost first transfer error")
				}
				for _, phase := range []string{"download", "upload"} {
					v := metric(c, phase+".goodput")
					if (v != nil && v.AtLeast) != (phase == r.lower) {
						t.Errorf("%s bound %+v", phase, v)
					}
				}
				for _, msg := range c.Inferences {
					for _, id := range msg.Basis {
						if metric(c, id) == nil {
							t.Errorf("missing basis %s", id)
						}
					}
				}
				for _, lang := range i18n.Supported {
					cat, _ := i18n.Load(lang)
					if r.key != "" && !cat.Has(r.key) {
						t.Errorf("%s missing %s", lang, r.key)
					}
					for _, msg := range c.Inferences {
						if !cat.Has("summary.why." + msg.Key) {
							t.Errorf("%s missing short reason %s", lang, msg.Key)
						}
					}
				}
			})
		}
	}
}

func goldenRun(m method) result.Run {
	o := measured(m)
	if m.id == CloudflareID {
		o.down.flows[0].server.minRTT = 42 * time.Millisecond
	} else {
		o.up.flows[0] = flow{}
	}
	c := o.check()
	c.ElapsedMs = 20250
	return result.Run{Schema: result.Schema, Tool: result.Tool{Name: "connverifier", Version: "v0.0.0-golden", Go: "go1.27.0", OS: "linux", Arch: "amd64"},
		RunID: "golden", Started: epoch, Ended: epoch.Add(20250 * time.Millisecond), ElapsedMs: 20250, Checks: []result.Check{c}}
}

func TestResultGolden(t *testing.T) {
	for _, m := range []method{cloudflare, librespeed} {
		t.Run(m.id, func(t *testing.T) {
			run := goldenRun(m)
			dir := filepath.Join("testdata", m.id)
			compare := func(file string, b []byte) {
				t.Helper()
				path := filepath.Join(dir, file)
				if *update {
					if err := os.MkdirAll(dir, 0755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, b, 0644); err != nil {
						t.Fatal(err)
					}
				}
				want, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(b, want) {
					t.Fatalf("golden %s: %v\n%s", file, err, b)
				}
			}
			var b bytes.Buffer
			if err := report.JSON(&b, run); err != nil {
				t.Fatal(err)
			}
			compare("run.json", b.Bytes())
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
					if strings.ContainsAny(b.String(), "{}") || slices.ContainsFunc([]string{"metric.", "param.", "note.", "inference.", "check."}, func(key string) bool { return strings.Contains(b.String(), key) }) {
						t.Errorf("unrendered text\n%s", b.String())
					}
					compare("run."+lang+".txt", b.Bytes())
				}
			}
		})
	}
}

func TestSharedResults(t *testing.T) {
	for _, tc := range []struct {
		m      method
		source string
	}{{cloudflare, "cloudflare"}, {librespeed, "librespeed_public"}, {librespeed, "librespeed_custom"}} {
		run := goldenRun(tc.m)
		local := run.Checks[0]
		local.Params["source_class"] = tc.source
		shared, err := share.Redact(run)
		if err != nil {
			t.Fatal(err)
		}
		c := shared.Checks[0]
		if c.Params["source_class"] != tc.source || c.Path.Node != "node-1" {
			t.Errorf("shared source/path %+v", c)
		}
		var public bytes.Buffer
		if err := report.JSON(&public, shared); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"colo", "city", "country", "server_name", "sponsor"} {
			if private, ok := local.Params[key].(string); ok && (c.Params[key] != share.Removed || strings.Contains(public.String(), private)) {
				t.Errorf("shared field %s", key)
			}
		}
		place := "Example City"
		if tc.m.id == LibreSpeedID {
			place = "Example Server"
		}
		for _, lang := range i18n.Supported {
			var both [2]bytes.Buffer
			cat, _ := i18n.Load(lang)
			for i, r := range []result.Run{run, shared} {
				if err := report.Summary(&both[i], r, cat); err != nil {
					t.Fatal(err)
				}
			}
			if !strings.Contains(both[0].String(), place) || strings.Contains(both[1].String(), place) || strings.Contains(both[1].String(), share.Removed) || !strings.Contains(both[1].String(), cat.Text("class."+tc.source, nil)) {
				t.Errorf("%s private/shared summaries\n%s\n%s", lang, &both[0], &both[1])
			}
		}
	}
}

func TestMethodDocumentsNameTheVersions(t *testing.T) {
	for _, id := range []string{CloudflareID, LibreSpeedID} {
		doc := id + ".md"
		for file, want := range map[string]string{doc: fmt.Sprintf("Method version **%d**.", MethodVersion), "README.md": fmt.Sprintf("| `%s` | %d | [%s](%s) |", id, MethodVersion, doc, doc)} {
			b, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "methods", file))
			if err != nil || !strings.Contains(string(b), want) {
				t.Errorf("%s missing %q: %v", file, want, err)
			}
		}
	}
}
