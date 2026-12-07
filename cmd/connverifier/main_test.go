package main

import (
	"fmt"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/probe/baseline"
	"github.com/Lynthar/ConnVerifier/internal/probe/capacity"
	"github.com/Lynthar/ConnVerifier/internal/probe/dns"
	"github.com/Lynthar/ConnVerifier/internal/probe/extern"
	"github.com/Lynthar/ConnVerifier/internal/probe/gateway"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/probe/ports"
	"github.com/Lynthar/ConnVerifier/internal/probe/udpload"
	"github.com/Lynthar/ConnVerifier/internal/verdict"
)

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
		{capacity.ID + ".md", capacity.MethodVersion},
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
		{"uses.md", verdict.MethodVersion},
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
