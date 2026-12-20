package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/compare"
	"github.com/Lynthar/ConnVerifier/internal/probe/baseline"
	"github.com/Lynthar/ConnVerifier/internal/probe/capacity"
	"github.com/Lynthar/ConnVerifier/internal/probe/dns"
	"github.com/Lynthar/ConnVerifier/internal/probe/extern"
	"github.com/Lynthar/ConnVerifier/internal/probe/gateway"
	"github.com/Lynthar/ConnVerifier/internal/probe/idle"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/probe/nat"
	"github.com/Lynthar/ConnVerifier/internal/probe/portmap"
	"github.com/Lynthar/ConnVerifier/internal/probe/ports"
	"github.com/Lynthar/ConnVerifier/internal/probe/stability"
	"github.com/Lynthar/ConnVerifier/internal/probe/udpload"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/share"
	"github.com/Lynthar/ConnVerifier/internal/store"
	"github.com/Lynthar/ConnVerifier/internal/verdict"
)

func TestReportInterruptedRecording(t *testing.T) {
	root := t.TempDir()
	for _, key := range []string{"HOME", "XDG_STATE_HOME", "LocalAppData"} {
		t.Setenv(key, root)
	}
	dir, err := store.Dir()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	o := output{noSave: true}
	if r, err := o.beginRecording(at); err != nil || r != nil {
		t.Fatalf("-no-save started a recording: %v, %v", r, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("-no-save created the results directory: %v", err)
	}
	const name = "20260102T030405Z-abcd.d"
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	for file, data := range map[string]string{
		"windows-0001.jsonl":       `{"family":"ipv4","start":"2026-01-02T03:04:05Z","end":"2026-01-02T03:04:15Z","sent":4,"received":3}`,
		"events.jsonl":             `{"family":"ipv4","at":"2026-01-02T03:04:07Z","kind":"loss","params":{"peak_pct":25}}`,
		".windows-0002.jsonl.part": "unfinished",
	} {
		if err := os.WriteFile(filepath.Join(path, file), []byte(data+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file, err := store.Save(dir, result.Run{Schema: result.Schema, RunID: "old1", Started: at.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	list := strings.Split(strings.TrimSpace(runCLI(t, "zh-CN", 0, "report", "-list")), "\n")
	if len(list) != 2 || !strings.Contains(list[0], name) || !strings.Contains(list[0], "中断 · 1 个事件 · 1 个窗口段") ||
		!strings.Contains(list[1], filepath.Base(file)) {
		t.Fatalf("report -list: %v", list)
	}
	out := runCLI(t, "en", 0, "report", "-format=json", name)
	var run result.Run
	if err := json.Unmarshal([]byte(out), &run); err != nil || !run.Interrupted || len(run.Checks) != 1 {
		t.Fatalf("report by basename: %s, %v", out, err)
	}
	c := run.Checks[0]
	if c.Status != result.Invalid || c.Path.Family != "ipv4" || c.Params["windows"] != name || c.ElapsedMs != 10000 ||
		len(c.Events) != 1 || !c.Events[0].Open || c.Events[0].DurationMs != 8000 {
		t.Fatalf("replayed check: %+v", c)
	}
	for _, tt := range []struct {
		lang string
		args []string
		want []string
	}{
		{"zh-CN", []string{"report", name}, []string{"仅已写入磁盘的部分", "25%"}},
		{"en", []string{"report", "-detail", path}, []string{"INVALID", "Time in valid windows: 10 s", "25%", "Only the recorded portion", name}},
	} {
		out := runCLI(t, tt.lang, 0, tt.args...)
		for _, want := range tt.want {
			if !strings.Contains(out, want) {
				t.Errorf("%v missing %q:\n%s", tt.args, want, out)
			}
		}
	}
	out = runCLI(t, "en", 0, "share", "-format=json", name)
	if err := json.Unmarshal([]byte(out), &run); err != nil || !run.Shared || run.Checks[0].Params["windows"] != share.Removed ||
		strings.Contains(out, name) {
		t.Fatalf("shared recording: %s, %v", out, err)
	}
}

func TestCommandArgs(t *testing.T) {
	for _, tc := range []struct {
		name                             string
		args                             []string
		ownsConsole, stdinTTY, stdoutTTY bool
		want                             []string
	}{
		{"explicit command", []string{"report", "-list"}, true, true, true, []string{"report", "-list"}},
		{"double click", nil, true, true, true, []string{"ui"}},
		{"own console with redirected streams", nil, true, false, false, []string{"ui"}},
		{"terminal", nil, false, true, true, []string{"check"}},
		{"redirected stdin", nil, false, false, true, nil},
		{"redirected stdout", nil, false, true, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := commandArgs(tc.args, tc.ownsConsole, tc.stdinTTY, tc.stdoutTTY)
			if !slices.Equal(got, tc.want) {
				t.Errorf("commandArgs = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestVersionOf(t *testing.T) {
	setting := func(kv ...string) []debug.BuildSetting {
		var s []debug.BuildSetting
		for i := 0; i < len(kv); i += 2 {
			s = append(s, debug.BuildSetting{Key: kv[i], Value: kv[i+1]})
		}
		return s
	}
	tests := []struct {
		name string
		info *debug.BuildInfo
		want string
	}{
		{"no build info", nil, "unknown"},
		{"module version wins", &debug.BuildInfo{
			Main:     debug.Module{Version: "v1.2.3"},
			Settings: setting("vcs.revision", "0123456789abcdef"),
		}, "v1.2.3"},
		{"devel falls back to revision", &debug.BuildInfo{
			Main:     debug.Module{Version: "(devel)"},
			Settings: setting("vcs.revision", "0123456789abcdef", "vcs.modified", "false"),
		}, "devel-0123456789ab"},
		{"dirty tree is marked", &debug.BuildInfo{
			Settings: setting("vcs.revision", "0123456789abcdef", "vcs.modified", "true"),
		}, "devel-0123456789ab+dirty"},
		{"no vcs info", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, "devel"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := versionOf(tt.info); got != tt.want {
				t.Fatalf("versionOf = %q, want %q", got, tt.want)
			}
		})
	}
}

// A result's method_version is read against the method documents, so each document
// and the index must name the version the code stamps.
func TestMethodDocumentsNameTheVersions(t *testing.T) {
	index, err := os.ReadFile("../../docs/methods/README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []struct {
		file    string
		version int
	}{
		{capacity.HoldID + ".md", capacity.HoldMethodVersion},
		{capacity.TCPID + ".md", capacity.TCPMethodVersion},
		{capacity.UDPID + ".md", capacity.UDPMethodVersion},
		{gateway.ID + ".md", gateway.MethodVersion},
		{dns.ID + ".md", dns.MethodVersion},
		{baseline.UDPID + ".md", baseline.MethodVersion},
		{baseline.TCPID + ".md", baseline.MethodVersion},
		{load.TCPID + ".md", load.MethodVersion},
		{load.QUICID + ".md", load.MethodVersion},
		{udpload.ID + ".md", udpload.MethodVersion},
		{extern.OoklaID + ".md", extern.MethodVersion},
		{extern.Iperf3ID + ".md", extern.MethodVersion},
		{ports.TCPID + ".md", ports.MethodVersion},
		{ports.UDPID + ".md", ports.MethodVersion},
		{idle.TCPID + ".md", idle.MethodVersion},
		{idle.UDPID + ".md", idle.MethodVersion},
		{stability.ID + ".md", stability.MethodVersion},
		{nat.PMTUID + ".md", nat.PMTUMethodVersion},
		{nat.NATID + ".md", nat.MethodVersion},
		{nat.InboundID + ".md", nat.MethodVersion},
		{portmap.ID + ".md", portmap.MethodVersion},
		{"uses.md", verdict.MethodVersion},
		{"compare.md", compare.MethodVersion},
	} {
		doc, err := os.ReadFile("../../docs/methods/" + m.file)
		if err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf("Method version **%d**.", m.version); !strings.Contains(string(doc), want) {
			t.Errorf("%s does not say %q", m.file, want)
		}
		if want := fmt.Sprintf("| %d | [%s](%s) |", m.version, m.file, m.file); !strings.Contains(string(index), want) {
			t.Errorf("the index has no row %q", want)
		}
	}
}

func TestCompareCommand(t *testing.T) {
	root := t.TempDir()
	for _, key := range []string{"HOME", "XDG_STATE_HOME", "LocalAppData"} {
		t.Setenv(key, root)
	}
	dir, err := store.Dir()
	if err != nil {
		t.Fatal(err)
	}
	var checks []result.Check
	for _, pkg := range []string{"baseline", "load"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "internal", "probe", pkg, "testdata", "run.json"))
		if err != nil {
			t.Fatal(err)
		}
		var r result.Run
		if err := json.Unmarshal(data, &r); err != nil {
			t.Fatal(err)
		}
		checks = append(checks, r.Checks...)
	}
	evening := time.Date(2026, 12, 14, 20, 0, 0, 0, time.FixedZone("UTC+8", 8*3600))
	for i, started := range []time.Time{evening, evening.Add(-6 * time.Hour)} {
		_, offset := started.Zone()
		run := result.Run{Schema: result.Schema, RunID: fmt.Sprintf("cmp%d", i), Started: started.UTC(), UTCOffsetS: &offset,
			Checks: checks, Uses: verdict.Uses(checks)}
		if _, err := store.Save(dir, run); err != nil {
			t.Fatal(err)
		}
	}
	bad := filepath.Join(dir, "20260101T000000Z-bad0.json")
	if err := os.WriteFile(bad, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runCLI(t, "en", 0, "compare")
	for _, want := range []string{"time-of-day comparison", "Node example, IPv4", "Runs: 1 at peak hours, 1 at other times", "Too few runs for a conclusion", "unreadable, excluded"} {
		if !strings.Contains(out, want) {
			t.Errorf("compare missing %q:\n%s", want, out)
		}
	}
	if out := runCLI(t, "en", 2, "compare", "-family", "5"); !strings.Contains(out, "-family must be 4 or 6") {
		t.Errorf("compare -family 5: %s", out)
	}
	if out := runCLI(t, "zh-CN", 0, "compare", "-node", "elsewhere"); !strings.Contains(out, "尚无可供对比") {
		t.Errorf("compare -node elsewhere: %s", out)
	}
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	var v compare.View
	if out := runCLI(t, "en", 0, "compare", "-format", "json", "-family", "4", "-days", "0"); json.Unmarshal([]byte(out), &v) != nil ||
		len(v.Paths) != 1 || v.Paths[0].PeakRuns != 1 || v.Paths[0].OtherRuns != 1 {
		t.Errorf("compare -format json: %s", out)
	}
}
