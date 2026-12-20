package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/probe/idle"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/verdict"
)

var update = flag.Bool("update", false, "rewrite golden files")

func TestListLine(t *testing.T) {
	r := result.Run{
		Started: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Checks:  []result.Check{{Status: result.Skip}, {Status: result.Pass}, {Status: result.Pass}},
	}
	for _, tc := range []struct{ lang, counts, node string }{
		{"en", "pass: 2, skipped: 1", "node Example"},
		{"zh-CN", "通过 2，跳过 1", "节点 Example"},
	} {
		cat, err := i18n.Load(tc.lang)
		if err != nil {
			t.Fatal(err)
		}
		const prefix = "file.json · 2026-01-02 03:04 · "
		r.Checks[1].Node = nil
		if got := ListLine(cat, "file.json", r); got != prefix+tc.counts {
			t.Fatalf("%s without node: %s", tc.lang, got)
		}
		r.Checks[1].Node = &result.NodeReport{Label: "Example"}
		if got := ListLine(cat, "file.json", r); got != prefix+tc.node+" · "+tc.counts {
			t.Fatalf("%s with node: %s", tc.lang, got)
		}
	}
}

// goldenChecks reads the checks of a probe package's golden result: the names and
// shapes that package really emits.
func goldenChecks(t *testing.T, pkg string, fixture ...string) []result.Check {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "probe", pkg, "testdata", filepath.Join(fixture...), "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	var r result.Run
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	return r.Checks
}

func envelope(checks []result.Check) result.Run {
	uses := verdict.Uses(checks)
	return result.Run{
		Started: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), ElapsedMs: 252_000,
		Checks: checks, Uses: uses, Notes: verdict.Notes(checks, uses),
	}
}

// summaryRuns are synthetic runs of each command, built from the golden checks.
func summaryRuns(t *testing.T) map[string]result.Run {
	var all []result.Check
	for _, pkg := range []string{"gateway", "dns", "baseline", "load", "udpload"} {
		all = append(all, goldenChecks(t, pkg)...)
	}
	for _, s := range []struct{ id, why string }{
		{"ndt7", "check.mlab_not_named"}, {"cloudflare", "check.cloudflare_not_named"}, {"librespeed", "check.librespeed_not_named"},
		{"ookla", "check.ookla_not_named"}, {"iperf3", "check.iperf3_not_named"},
	} {
		fs := []string{"ipv4", "ipv6"}
		if s.id == "ookla" {
			fs = []string{""}
		}
		for _, f := range fs {
			all = append(all, result.Check{ID: s.id, Status: result.Skip, Path: result.Path{Family: f, Protocol: "tcp"},
				Warnings: []result.Message{{Key: s.why}}})
		}
	}
	check := envelope(all)
	check.Host = &result.Host{Interfaces: []result.Interface{{Family: "ipv4", Route: result.RouteNode, Kind: "wifi"}}}

	bare := append(goldenChecks(t, "gateway"), goldenChecks(t, "dns")...)
	bare = append(bare, result.Check{ID: "dns", Status: result.Skip, Path: result.Path{Family: "ipv6"},
		Warnings: []result.Message{{Key: "dns.skip.no_resolver", Params: map[string]any{"family": "ipv6"}}}})
	for _, id := range []string{"udp-baseline", "tcp-baseline", "tcp-load", "quic-load", "udp-load"} {
		bare = append(bare, result.Check{ID: id, Status: result.Skip, Warnings: []result.Message{{Key: "check.no_invite"}}})
	}
	bare = append(bare, goldenChecks(t, "ndt7")...)
	bare = append(bare, result.Check{ID: "ndt7", Status: result.Skip, Path: result.Path{Family: "ipv6", Protocol: "tcp"},
		Warnings: []result.Message{{Key: "check.open_no_family", Params: map[string]any{"family": "ipv6"}}}})
	for _, id := range []string{"cloudflare", "librespeed"} {
		bare = append(bare, goldenChecks(t, "webload", id)...)
		bare = append(bare, result.Check{ID: id, Status: result.Skip, Path: result.Path{Family: "ipv6", Protocol: "tcp"},
			Warnings: []result.Message{{Key: "check.open_no_family", Params: map[string]any{"family": "ipv6"}}}})
	}
	for _, id := range []string{"ookla", "iperf3"} {
		bare = append(bare, goldenChecks(t, "extern", id)...)
	}
	noNode := envelope(bare)
	noNode.Interrupted = true

	return map[string]result.Run{
		"check":    check,
		"no-node":  noNode,
		"capacity": envelope(goldenChecks(t, "capacity")),
		"ports":    envelope(goldenChecks(t, "ports")),
	}
}

func TestSummaryGolden(t *testing.T) {
	for name, run := range summaryRuns(t) {
		for _, lang := range i18n.Supported {
			cat, err := i18n.Load(lang)
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if err := Summary(&got, run, cat); err != nil {
				t.Fatal(err)
			}
			golden(t, "summary-"+name+"."+lang+".txt", got.Bytes())
			noRawText(t, name+" "+lang, got.String())
		}
	}
}

func TestSummaryUnnamedOpenChecks(t *testing.T) {
	cat, _ := i18n.Load("en")
	node := summaryRuns(t)["check"]
	services := []string{"ndt7", "cloudflare", "librespeed", "ookla", "iperf3"}
	unselected := result.Message{Key: "check.not_selected"}
	webFlags := "-cloudflare (requires an account token), -librespeed, -ookla, -iperf3 HOST"
	for _, tc := range []struct {
		name  string
		skips map[string]result.Message
		shown []string
		flags string
	}{
		{"default node checks", nil, nil, "-mlab, " + webFlags},
		{"M-Lab daily limit", map[string]result.Message{"ndt7": {Key: "check.open_daily", Params: map[string]any{"limit": 4}}},
			[]string{"ndt7"}, webFlags},
		{"Cloudflare daily limit", map[string]result.Message{"cloudflare": {Key: "check.open_daily", Params: map[string]any{"limit": 4}}},
			[]string{"cloudflare"}, "-mlab, -librespeed, -ookla, -iperf3 HOST"},
		{"only node checks selected", map[string]result.Message{"ndt7": unselected, "cloudflare": unselected, "librespeed": unselected,
			"ookla": unselected, "iperf3": unselected},
			services, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := node
			run.Checks = slices.Clone(node.Checks)
			for i, c := range run.Checks {
				if why, ok := tc.skips[c.ID]; ok {
					run.Checks[i].Warnings = []result.Message{why}
				}
			}
			checkViewText(t, run)
			var summary, detail bytes.Buffer
			if err := Summary(&summary, run, cat); err != nil {
				t.Fatal(err)
			}
			if err := Text(&detail, run, cat); err != nil {
				t.Fatal(err)
			}
			rows, notes, _ := strings.Cut(summary.String(), cat.Text("summary.notes", nil)+"\n")
			for _, c := range run.Checks {
				if !slices.Contains(services, c.ID) {
					continue
				}
				name := checkName(cat, c.ID, nil)
				if f := familyText(c.Path.Family); f != "" {
					name += " (" + f + ")"
				}
				if strings.Contains(rows, name) != slices.Contains(tc.shown, c.ID) {
					t.Errorf("wrong checks shown for %s:\n%s", name, rows)
				}
				if !strings.Contains(detail.String(), Message(cat, c.Warnings[0])) {
					t.Errorf("skip reason for %s missing from full text", name)
				}
			}
			var hints []string
			for line := range strings.Lines(notes) {
				if strings.Contains(line, "-mlab") || strings.Contains(line, "-cloudflare") || strings.Contains(line, "-librespeed") ||
					strings.Contains(line, "-ookla") || strings.Contains(line, "-iperf3") {
					hints = append(hints, strings.TrimSpace(line))
				}
			}
			var want []string
			if tc.flags != "" {
				want = []string{"- " + cat.Text("summary.open_flags", map[string]any{"flags": tc.flags})}
			}
			if !slices.Equal(hints, want) {
				t.Errorf("flag hints %q, want %q", hints, want)
			}
		})
	}
}

// A good answer shows its loss and round trip; a loaded one is named by the phase
// that decided it, or by any load when every phase was good.
func TestUseLine(t *testing.T) {
	cat, err := i18n.Load("zh-CN")
	if err != nil {
		t.Fatal(err)
	}
	part := func(id string, st result.Status, unit string, v float64) result.Component {
		return result.Component{ID: id, Status: st, Unit: unit, Value: &v}
	}
	idle := result.Condition{ID: "idle", Status: result.Pass, Components: []result.Component{
		part("loss", result.Pass, result.UnitPercent, 0), part("round_trip", result.Pass, result.UnitMs, 20),
		part("excess_delay", result.Pass, result.UnitMs, 3), part("bandwidth.download", result.Pass, result.UnitMbps, 300),
	}}
	loaded := func(st result.Status, rtt float64) result.Condition {
		return result.Condition{ID: "loaded", Status: st, Check: "tcp-load", Phase: "upload", Components: []result.Component{
			part("loss", result.Pass, result.UnitPercent, 0), part("round_trip", st, result.UnitMs, rtt),
		}}
	}
	for _, tc := range []struct {
		name   string
		loaded result.Condition
		want   string
	}{
		{"loaded fails in the upload phase", loaded(result.Fail, 300),
			"  视频会议：满足（丢包率 0%，往返时延 p95 20 ms）\n    线路上同时有上传时：不满足（往返时延 p95 300 ms）"},
		{"loaded good in every phase", loaded(result.Pass, 25),
			"  视频会议：满足（丢包率 0%，往返时延 p95 20 ms）\n    线路上同时有上传或下载时：满足（丢包率 0%，往返时延 p95 25 ms）"},
	} {
		u := result.Use{ID: "video_call", Conditions: []result.Condition{idle, tc.loaded}}
		conditions := useView(cat, u).Conditions
		if len(conditions) != 2 {
			t.Fatalf("%s: got %d conditions, want 2", tc.name, len(conditions))
		}
		if got := conditions[0].Text + "\n" + conditions[1].Text; got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

func TestLongLivedSummary(t *testing.T) {
	path := result.Path{Node: "192.0.2.10:7443", Family: "ipv4"}
	tcp := result.Millis("idle.survived", 30*time.Minute, 0)
	tcp.AtLeast = true
	run := envelope([]result.Check{
		{ID: idle.TCPID, Path: path, Status: result.Pass, Metrics: []result.Metric{tcp}},
		{ID: idle.UDPID, Path: path, Status: result.Pass, Metrics: []result.Metric{
			result.Millis("idle.survived", 126*time.Second, 0), result.Millis("idle.lost", 138*time.Second, 0),
		}},
	})
	run.Schema = result.Schema
	var stored bytes.Buffer
	if err := JSON(&stored, run); err != nil {
		t.Fatal(err)
	}
	saved, err := Parse(&stored)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ lang, want string }{
		{"en", "  Long-lived connections: suitable (TCP idle timeout ≥ 30 min, UDP idle timeout 2.1–2.3 min)"},
		{"zh-CN", "  长连接：满足（TCP 空闲超时 ≥ 30 min，UDP 空闲超时 2.1–2.3 min）"},
	} {
		cat, err := i18n.Load(tc.lang)
		if err != nil {
			t.Fatal(err)
		}
		var summary bytes.Buffer
		if err := Summary(&summary, saved, cat); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(strings.Split(summary.String(), "\n"), tc.want) {
			t.Errorf("%s: missing %q in saved summary:\n%s", tc.lang, tc.want, summary.String())
		}
	}
}

// The full text shows every use with its quantities, lines and sources.
func TestUsesGolden(t *testing.T) {
	runs := map[string]result.Run{
		"uses":           summaryRuns(t)["check"],
		"uses.stability": envelope(goldenChecks(t, "idle")),
	}
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		for name, run := range runs {
			var b strings.Builder
			NewDetailView(run, cat).Uses.writeText(&b)
			golden(t, name+"."+lang+".txt", []byte(b.String()))
			noRawText(t, name+" "+lang, b.String())
			var full bytes.Buffer
			if err := Text(&full, run, cat); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(full.String(), b.String()) {
				t.Errorf("%s %s: the full text does not hold the uses section", name, lang)
			}
		}
	}
}

// Every check that measured has a headline whose every placeholder is one of its
// metrics.
func TestHeadlinesNameRealMetrics(t *testing.T) {
	for _, pkg := range []string{"gateway", "dns", "baseline", "load", "udpload", "ndt7", "capacity", "ports"} {
		for _, c := range goldenChecks(t, pkg) {
			for _, lang := range i18n.Supported {
				cat, _ := i18n.Load(lang)
				line := checkLine(cat, 0, c, map[string]bool{}, false).Text
				if strings.Contains(line, cat.Text("summary.na", nil)) || strings.Contains(line, "summary.") {
					t.Errorf("%s %s: %q", c.ID, lang, line)
				}
			}
		}
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from golden; run with -update after checking the change\n--- got ---\n%s", name, got)
	}
}

// noRawText fails on a catalog key or a placeholder left in rendered text.
func noRawText(t *testing.T, what, text string) {
	t.Helper()
	for _, raw := range []string{"summary.", "use.", "component.", "condition.", "phase.", "note.", "detail.", "section.", ".short", "{", "}"} {
		if strings.Contains(text, raw) {
			t.Errorf("%s: %q left in\n%s", what, raw, text)
		}
	}
}

// A result read back from its JSON renders as it did when it was made: the full
// text of every probe package's golden result, from its golden JSON.
func TestParseRendersAsBefore(t *testing.T) {
	for _, pkg := range []string{"capacity", "baseline", "load", "udpload", "ndt7", "gateway", "dns", "ports"} {
		dir := filepath.Join("..", "probe", pkg, "testdata")
		data, err := os.ReadFile(filepath.Join(dir, "run.json"))
		if err != nil {
			t.Fatal(err)
		}
		run, err := Parse(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("%s: %v", pkg, err)
		}
		t.Run(pkg, func(t *testing.T) { checkViewText(t, run) })
		var again bytes.Buffer
		if err := JSON(&again, run); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(again.Bytes(), data) {
			t.Errorf("%s: the JSON changes when read and written again", pkg)
		}
		for _, lang := range i18n.Supported {
			cat, _ := i18n.Load(lang)
			want, err := os.ReadFile(filepath.Join(dir, "run."+lang+".txt"))
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if err := Text(&got, run, cat); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Bytes(), want) {
				t.Errorf("%s %s: the text of the result read back differs from the golden text\n%s", pkg, lang, firstDiff(got.String(), string(want)))
			}
		}
	}
	if _, err := Parse(strings.NewReader(`{"schema":"something/else"}`)); err == nil {
		t.Error("a file that is not a result was accepted")
	}
}

func firstDiff(got, want string) string {
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i := range min(len(g), len(w)) {
		if g[i] != w[i] {
			return "got:  " + g[i] + "\nwant: " + w[i]
		}
	}
	return "lengths differ"
}
