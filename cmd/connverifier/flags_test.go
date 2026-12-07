package main

import (
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/node"
	"github.com/Lynthar/ConnVerifier/internal/probe/capacity"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/runner"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--cli" {
		os.Args = os.Args[1:]
		main()
		return
	}
	os.Exit(m.Run())
}

func runCLI(t *testing.T, lang string, status int, args ...string) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"--cli"}, args...)...)
	cmd.Env = append(os.Environ(), "LC_ALL="+lang, nodeclient.InviteEnv+"=unused")
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != status {
		t.Fatalf("%v: %v, want exit %d\n%s", args, err, status, out)
	}
	return string(out)
}

func TestFlagHelp(t *testing.T) {
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"check", "capacity", "ports", "report", "share", "forget", "serve", "invite create", "invite list", "invite revoke", "version"} {
			t.Run(lang+"/"+name, func(t *testing.T) {
				args := strings.Fields(name)
				if name == "check" {
					args = append(args, "-lang=en")
				}
				help := runCLI(t, lang, 0, append(args, "-h")...)
				rows := strings.Split(strings.TrimSuffix(help, "\n"), "\n  -")
				if want := cat.Text("usage.flags", map[string]any{"command": "connverifier " + name}); rows[0] != want {
					t.Fatalf("help heading = %q, want %q", rows[0], want)
				}
				command := args[0]
				if command != "version" && len(rows) == 1 {
					t.Fatal("help has no flags")
				}
				for _, row := range rows[1:] {
					signature, usage, ok := strings.Cut(row, "\t")
					key := "flag." + command + "." + strings.Fields(signature)[0]
					usage = strings.TrimSpace(usage)
					if !ok || !cat.Has(key) || usage == "" || strings.HasPrefix(usage, "(default ") ||
						strings.Contains(usage, key) || strings.ContainsAny(usage, "{}") {
						t.Errorf("missing or incomplete %s: %q", key, row)
					}
				}
				if name == "check" && (!strings.Contains(help, cat.Text("flag.check.rate", nil)) ||
					!strings.Contains(help, "-iperf3 HOST[:PORT]") || !strings.Contains(help, "-ndt7-server URL")) {
					t.Error("help lost the detected language or a parameter name")
				}
			})
		}
	}
}

func TestRegisteredFlagsHaveEmptyUsage(t *testing.T) {
	for name, register := range map[string]func(*flag.FlagSet){
		"check": (&runner.Config{}).RegisterFlags, "capacity": (&capacity.Config{}).RegisterFlags,
		"ports": (&runner.PortsConfig{}).RegisterFlags, "serve": (&node.Config{}).RegisterFlags,
	} {
		fs := flag.NewFlagSet(name, flag.ContinueOnError)
		register(fs)
		fs.VisitAll(func(f *flag.Flag) {
			if f.Usage != "" {
				t.Errorf("%s -%s registered with help %q", name, f.Name, f.Usage)
			}
		})
	}
}

func TestUIFlagHelp(t *testing.T) {
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		fs := flag.NewFlagSet("ui", flag.ContinueOnError)
		fs.String("lang", "", "")
		fs.Bool("no-browser", false, "")
		localizeFlags(fs, "ui", cat)
		fs.VisitAll(func(f *flag.Flag) {
			if !cat.Has("flag.ui."+f.Name) || f.Usage == "" || strings.ContainsAny(f.Usage, "{}") {
				t.Errorf("%s ui -%s: incomplete help %q", lang, f.Name, f.Usage)
			}
		})
	}
}

func TestCLIUsageAndErrors(t *testing.T) {
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		want := cat.Text("usage.text", nil)
		if runCLI(t, lang, 0, "help") != want || runCLI(t, lang, 2) != want {
			t.Errorf("help or bare invocation omitted the %s usage", lang)
		}
	}
	for _, tc := range []struct {
		locale, key, messageLang string
		args                     []string
	}{
		{"zh-CN", "config.load.interval", "en", []string{"check", "-lang=en", "-load-interval=1ms"}},
		{"zh-CN", "config.extern.iperf_host", "en", []string{"check", "-iperf3=--help"}}, // the flag package reports a value it cannot set, in English
		{"en", "config.cmd.label", "zh-CN", []string{"invite", "create", "-lang=zh-CN"}},
	} {
		cat, err := i18n.Load(tc.messageLang)
		if err != nil {
			t.Fatal(err)
		}
		got := runCLI(t, tc.locale, 2, tc.args...)
		want := cat.Text(tc.key, nil)
		if tc.key != "config.extern.iperf_host" {
			want = cat.Text("config.invalid", map[string]any{"error": want})
		}
		if !cat.Has(tc.key) || !strings.Contains(got, want) {
			t.Errorf("%v: got %q, want %q", tc.args, got, want)
		}
	}
}
