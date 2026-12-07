package runner

import (
	"context"
	"errors"
	"flag"
	"io"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/probe/extern"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/probe/ndt7"
	"github.com/Lynthar/ConnVerifier/internal/probe/webload"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/store"
)

// want names the skip reason for each family in order, or "" for a measured result.
func assertOpenRows(t *testing.T, p Plan, id string, want ...string) {
	t.Helper()
	p.settle = 0
	checks, err := p.appendOpen(t.Context(), nil, "test", false, &runSteps{total: p.Steps()})
	if err != nil {
		t.Fatal(err)
	}
	var rows []result.Check
	for _, c := range checks {
		if c.ID == id {
			rows = append(rows, c)
		}
	}
	if len(rows) != len(want) {
		t.Fatalf("%s rows: %+v, want %d", id, rows, len(want))
	}
	method := webload.MethodVersion
	if id == ndt7.ID {
		method = ndt7.MethodVersion
	}
	for i, c := range rows {
		f := p.Families()[i]
		if c.MethodVersion != method || c.Path != (result.Path{Family: f, Protocol: "tcp"}) {
			t.Fatalf("unexpected %s row: %+v", id, c)
		}
		if want[i] == "" {
			if c.Status != result.Pass {
				t.Errorf("%s: got %s %v, want a measurement", f, c.Status, c.Warnings)
			}
			continue
		}
		if c.Status != result.Skip || len(c.Warnings) != 1 || c.Warnings[0].Key != want[i] {
			t.Fatalf("%s: got %s %v, want SKIP %s", f, c.Status, c.Warnings, want[i])
		}
		params := c.Warnings[0].Params
		switch want[i] {
		case "check.open_no_family", "check.server_without_family":
			if params["family"] != f {
				t.Errorf("%s: missing family in %v", f, params)
			}
		case "check.open_daily":
			if params["limit"] != 4 {
				t.Errorf("%s: missing numeric limit in %v", f, params)
			}
		}
	}
}

func TestMLabOffer(t *testing.T) {
	for _, tt := range []struct {
		name        string
		args        []string
		interactive bool
		v6          bool
		offers      bool
		stress      int
		rows        []string
	}{
		{"default in terminal", nil, true, true, true, 0, []string{"", ""}},
		{"only IPv4 available", nil, true, false, true, 0, []string{"", "check.open_no_family"}},
		{"no family available", []string{"-family", "6"}, true, false, false, 0, []string{"check.open_no_family"}},
		{"non-interactive default", nil, false, true, false, 0, []string{"check.mlab_not_named", "check.mlab_not_named"}},
		{"node invite", []string{"-node", invite("192.0.2.1:7443")}, true, true, false, 3, []string{"check.mlab_not_named", "check.mlab_not_named"}},
		{"only gateway", []string{"-only", "gateway"}, true, true, false, 0, []string{"check.not_selected", "check.not_selected"}},
		{"named on IPv6", []string{"-only", "ndt7", "-family", "6"}, true, true, false, 1, []string{""}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, err := parsed(t, tt.v6, tt.args...).Plan(t.Context(), tt.interactive)
			if err != nil {
				t.Fatal(err)
			}
			if p.OffersMLab() != tt.offers || p.Stress() != tt.stress {
				t.Fatalf("offer %v, stress %d; want %v, %d", p.OffersMLab(), p.Stress(), tt.offers, tt.stress)
			}
			assertOpenRows(t, p, ndt7.ID, tt.rows...)
			if tt.offers {
				p.DeclineMLab()
				if p.OffersMLab() || p.NeedsSave() || p.Stress() != tt.stress || len(p.Notice()) != 1 {
					t.Fatal("declined M-Lab still included in the confirmation")
				}
				want := slices.Clone(tt.rows)
				for i, key := range want {
					if key == "" {
						want[i] = "check.mlab_declined"
					}
				}
				assertOpenRows(t, p, ndt7.ID, want...)
			}
		})
	}
}

func TestOpenDailyLimits(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "results")
	now := time.Now()
	check := func(id, source string, st result.Status) result.Check {
		return result.Check{ID: id, Status: st, Params: map[string]any{"source_class": source}}
	}
	save := func(id string, age time.Duration, checks ...result.Check) {
		t.Helper()
		_, err := store.Save(dir, result.Run{Schema: result.Schema, RunID: id, Started: now.Add(-age), Checks: checks})
		if err != nil {
			t.Fatal(err)
		}
	}
	mlab := check(ndt7.ID, "mlab", result.Pass)
	libre := check(webload.LibreSpeedID, "librespeed_public", result.Pass)
	save("old1", 25*time.Hour, mlab, libre)
	save("both", 23*time.Hour, mlab, check(ndt7.ID, "mlab", result.Warn), libre, check(webload.LibreSpeedID, "librespeed_public", result.Warn))
	save("fail", time.Hour, check(ndt7.ID, "mlab", result.Error), check(ndt7.ID, "mlab", result.Skip),
		check(ndt7.ID, "custom", result.Pass), check("tcp-load", "mlab", result.Pass),
		check(webload.LibreSpeedID, "librespeed_public", result.Error), check(webload.LibreSpeedID, "librespeed_public", result.Skip),
		check(webload.LibreSpeedID, "librespeed_custom", result.Pass), check(ndt7.ID, "librespeed_public", result.Pass))
	cfg := parsed(t, true, "-only", "ndt7,librespeed")
	cfg.savedSince = func(since time.Time) ([]result.Run, error) { return store.Since(dir, since) }
	plan := func(cfg Config, interactive bool, stress int) Plan {
		t.Helper()
		p, err := cfg.Plan(t.Context(), interactive)
		if err != nil || p.Stress() != stress {
			t.Fatalf("stress %d, %v; want %d", p.Stress(), err, stress)
		}
		return p
	}
	p := plan(cfg, false, 2)
	assertOpenRows(t, p, ndt7.ID, "", "check.open_daily")
	assertOpenRows(t, p, webload.LibreSpeedID, "", "check.open_daily")
	if n := p.Notice(); !p.NeedsSave() || len(n) != 3 || n[0].Params["gbit_mb"] != int64(3250+3125) {
		t.Errorf("notice for one test per service: %+v", n)
	}
	v6 := cfg
	v6.outbound = func(_ context.Context, family string) (netenv.Route, error) {
		if family == "ipv4" {
			return netenv.Route{}, netenv.ErrNoRoute
		}
		return netenv.Route{}, nil
	}
	p = plan(v6, false, 2)
	assertOpenRows(t, p, ndt7.ID, "check.open_no_family", "")
	assertOpenRows(t, p, webload.LibreSpeedID, "check.open_no_family", "")
	save("last", time.Minute, check(ndt7.ID, "mlab", result.Invalid))
	p = plan(cfg, false, 1)
	assertOpenRows(t, p, ndt7.ID, "check.open_daily", "check.open_daily")
	assertOpenRows(t, p, webload.LibreSpeedID, "", "check.open_daily")
	if n := p.Notice(); !p.NeedsSave() || len(n) != 2 || n[1].Key != "librespeed.notice" {
		t.Errorf("only the LibreSpeed public list still runs: %+v", n)
	}
	save("lib4", time.Minute, check(webload.LibreSpeedID, "librespeed_public", result.Invalid))
	p = plan(cfg, false, 0)
	assertOpenRows(t, p, ndt7.ID, "check.open_daily", "check.open_daily")
	assertOpenRows(t, p, webload.LibreSpeedID, "check.open_daily", "check.open_daily")
	if p.NeedsSave() || len(p.Notice()) != 1 || p.Notice()[0].Params["mb"] != int64(0) {
		t.Fatal("exhausted limits still require saving or announce public traffic")
	}
	unreadable := errors.New("cannot read results directory")
	cfg.savedSince = func(time.Time) ([]result.Run, error) { return nil, unreadable }
	if _, err := cfg.Plan(t.Context(), false); !errors.Is(err, unreadable) {
		t.Fatalf("Plan with unreadable history: %v", err)
	}
	p = plan(cfg, true, 4)
	assertOpenRows(t, p, ndt7.ID, "", "")
	assertOpenRows(t, p, webload.LibreSpeedID, "", "")
	cfg.outbound = func(context.Context, string) (netenv.Route, error) { return netenv.Route{}, netenv.ErrNoRoute }
	p = plan(cfg, false, 0)
	assertOpenRows(t, p, ndt7.ID, "check.open_no_family", "check.open_no_family")
	assertOpenRows(t, p, webload.LibreSpeedID, "check.open_no_family", "check.open_no_family")
}

func TestOpenCustomFamilies(t *testing.T) {
	for _, tt := range []struct {
		host  string
		v6    bool
		addrs []netip.Addr
		err   error
		rows  []string
	}{
		{"192.0.2.8:80", true, nil, nil, []string{"", "check.server_without_family"}},
		{"[2001:db8::2]", true, nil, nil, []string{"check.server_without_family", ""}},
		{"speed.example", true, []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.8")}, nil, []string{"", "check.server_without_family"}},
		{"speed.example", true, []netip.Addr{netip.MustParseAddr("2001:db8::2")}, nil, []string{"check.server_without_family", ""}},
		{"speed.example", true, nil, errors.New("DNS failed"), []string{"", ""}},
		{"192.0.2.8", false, nil, nil, []string{"", "check.open_no_family"}},
	} {
		for _, s := range []struct{ id, server string }{
			{ndt7.ID, "ws://" + tt.host}, {webload.LibreSpeedID, "https://" + tt.host + "/backend"},
		} {
			t.Run(s.server, func(t *testing.T) {
				cfg := parsed(t, tt.v6, "-"+s.id+"-server", s.server, "-only", s.id)
				cfg.savedSince = func(time.Time) ([]result.Run, error) {
					return nil, errors.New("custom server read public test history")
				}
				cfg.lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
					if host != "speed.example" {
						t.Fatalf("looked up an IP literal: %s", host)
					}
					return tt.addrs, tt.err
				}
				p, err := cfg.Plan(t.Context(), false)
				if err != nil {
					t.Fatal(err)
				}
				assertOpenRows(t, p, s.id, tt.rows...)
				if p.NeedsSave() || p.OffersMLab() || len(p.Notice()) != 1 {
					t.Fatal("custom server required saving or got a public service disclosure")
				}
			})
		}
	}
}

func TestOpenNotice(t *testing.T) {
	t.Setenv(webload.CloudflareTokenEnv, "example-token")
	node := invite("192.0.2.10:7443")
	plan := func(args ...string) Plan {
		t.Helper()
		p, err := parsed(t, true, args...).Plan(t.Context(), true)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	nodeOnly := plan("-node", node)
	base := nodeOnly.Notice()[0].Params
	for _, tt := range []struct {
		p           Plan
		mb, gbit    int64
		stress      int
		disclosures []string
	}{
		{plan(), 12000, 6500, 0, []string{"mlab.notice"}},
		{plan("-mlab", "-node", node), base["mb"].(int64) + 12000, base["gbit_mb"].(int64) + 6500, 5, []string{"mlab.notice"}},
		{plan("-ndt7-server", "ws://192.0.2.9", "-node", node), base["mb"].(int64) + 6000, base["gbit_mb"].(int64) + 3250, 4, nil},
		{plan("-only", "cloudflare", "-family", "6"), -1, 3125, 1, []string{"cloudflare.notice"}},
		{plan("-only", "librespeed"), -1, 6250, 2, []string{"librespeed.notice"}},
		{plan("-only", "dns", "-librespeed-server", "http://192.0.2.9"), -1, 3125, 1, nil},
		{plan("-only", "ookla"), -1, 2000, 1, []string{"ookla.notice"}},
		{plan("-only", "ookla", "-family", "6", "-iperf3", "192.0.2.9"), -1, 2000, 1, []string{"ookla.notice"}},
		{plan("-only", "iperf3", "-iperf3", "speed.example", "-ookla"), -1, 7000, 3, []string{"ookla.notice", "iperf3.notice"}},
		{plan("-only", "ndt7", "-family", "6", "-librespeed-server", "http://192.0.2.9"), 6000, 3250, 1, []string{"mlab.notice"}},
		{plan("-node", node, "-mlab", "-cloudflare", "-librespeed"), -1, base["gbit_mb"].(int64) + 6500 + 2*6250, 9,
			[]string{"mlab.notice", "cloudflare.notice", "librespeed.notice"}},
	} {
		n := tt.p.Notice()
		if tt.p.Stress() != tt.stress || n[0].Params["gbit_mb"] != tt.gbit {
			t.Errorf("stress %d, traffic %v; want %d, %d/%d MB", tt.p.Stress(), n, tt.stress, tt.mb, tt.gbit)
		}
		if tt.mb < 0 {
			if _, capped := n[0].Params["mb"]; capped || n[0].Key != "load.notice_uncapped" {
				t.Errorf("expected uncapped traffic: %v", n)
			}
		} else if n[0].Key != "load.notice" || n[0].Params["mb"] != tt.mb {
			t.Errorf("expected a cap of %d MB: %v", tt.mb, n)
		}
		var keys []string
		for _, m := range n[1:] {
			keys = append(keys, m.Key)
			if m.Key == "mlab.notice" && (m.Params["mb"] != int64(6000) || m.Params["gbit_mb"] != int64(3250)) {
				t.Errorf("wrong M-Lab per-family traffic: %v", m)
			}
		}
		if !slices.Equal(keys, tt.disclosures) {
			t.Errorf("disclosures %v, want %v", keys, tt.disclosures)
		}
	}
}

func TestWebCheckSkips(t *testing.T) {
	t.Setenv(webload.CloudflareTokenEnv, "example-token")
	for _, tt := range []struct {
		args      []string
		cf, libre []string
	}{
		{nil, []string{"check.cloudflare_not_named", "check.cloudflare_not_named"}, []string{"check.librespeed_not_named", "check.librespeed_not_named"}},
		{[]string{"-only", "dns"}, []string{"check.not_selected", "check.not_selected"}, []string{"check.not_selected", "check.not_selected"}},
		{[]string{"-only", "librespeed", "-cloudflare"}, []string{"", "check.open_no_family"}, []string{"", "check.open_no_family"}},
	} {
		cfg := parsed(t, false, tt.args...)
		p, err := cfg.Plan(t.Context(), true)
		if err != nil {
			t.Fatal(err)
		}
		assertOpenRows(t, p, webload.CloudflareID, tt.cf...)
		assertOpenRows(t, p, webload.LibreSpeedID, tt.libre...)
	}
}

func TestOpenNeedsSave(t *testing.T) {
	t.Setenv(webload.CloudflareTokenEnv, "example-token")
	for _, tt := range []struct {
		args []string
		want bool // without a terminal
	}{
		{[]string{"-only", "ndt7"}, true},
		{[]string{"-only", "librespeed"}, true},
		{[]string{"-only", "cloudflare"}, false},
		{[]string{"-only", "dns", "-librespeed", "-librespeed-server", "https://192.0.2.10/backend"}, false},
		{[]string{"-only", "ndt7", "-ndt7-server", "ws://192.0.2.10"}, false},
		{[]string{"-only", "librespeed", "-family", "6"}, false},
		{[]string{"-only", "ookla", "-iperf3", "192.0.2.10"}, false},
	} {
		for _, interactive := range []bool{false, true} {
			cfg := parsed(t, false, tt.args...)
			p, err := cfg.Plan(t.Context(), interactive)
			if err != nil {
				t.Fatal(err)
			}
			if want := !interactive && tt.want; p.NeedsSave() != want {
				t.Errorf("%v interactive=%v: NeedsSave = %v, want %v", tt.args, interactive, p.NeedsSave(), want)
			}
		}
	}
}

func TestDeclineMLabKeepsNamedWebChecks(t *testing.T) {
	t.Setenv(webload.CloudflareTokenEnv, "example-token")
	p, err := parsed(t, true, "-cloudflare", "-librespeed").Plan(t.Context(), true)
	if err != nil || !p.OffersMLab() {
		t.Fatalf("M-Lab offer missing: %v", err)
	}
	p.DeclineMLab()
	assertOpenRows(t, p, ndt7.ID, "check.mlab_declined", "check.mlab_declined")
	assertOpenRows(t, p, webload.CloudflareID, "", "")
	assertOpenRows(t, p, webload.LibreSpeedID, "", "")
	n := p.Notice()
	if p.OffersMLab() || p.Stress() != 4 || len(n) != 3 || n[0].Params["gbit_mb"] != int64(12500) ||
		n[1].Key != "cloudflare.notice" || n[2].Key != "librespeed.notice" {
		t.Errorf("confirmation after declining M-Lab: %v", n)
	}
}

func TestCheckSettlesBetweenOpenChecks(t *testing.T) {
	const server = "ws://speed.example:8080"
	const libreServer = "https://libre.example/backend"
	const token = "example-Token.1+/="
	t.Setenv(webload.CloudflareTokenEnv, token)
	cfg := parsed(t, true, "-only", "tcp-load", "-node", invite("192.0.2.10:7443"),
		"-ndt7-server", server, "-cloudflare", "-librespeed", "-librespeed-server", libreServer, "-dial-timeout", "1s",
		"-ookla", "-iperf3", "speed.example:15201")
	cfg.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.8"), netip.MustParseAddr("2001:db8::8")}, nil
	}
	var order []string
	var last time.Time
	const settle = 25 * time.Millisecond
	cfg.runLoad = func(context.Context, load.Config, protocol.Invite, string, []result.Check) (result.Check, error) {
		order = append(order, "tcp-load")
		last = time.Now()
		return result.Check{ID: load.TCPID, Status: result.Pass}, nil
	}
	record := func(id, f string) (result.Check, error) {
		if elapsed := time.Since(last); elapsed < settle {
			t.Errorf("%s %s started %v after the previous load, want at least %v", id, f, elapsed, settle)
		}
		order = append(order, id+" "+f)
		last = time.Now()
		return result.Check{ID: id, Status: result.Pass, Path: result.Path{Family: f}}, nil
	}
	cfg.runNDT7 = func(_ context.Context, cfg ndt7.Config, f, v string) (result.Check, error) {
		if cfg.ServerURL != server || cfg.DialTimeout != time.Second || v != "example" {
			t.Errorf("ndt7 got %q, timeout %v, version %q", cfg.ServerURL, cfg.DialTimeout, v)
		}
		return record(ndt7.ID, f)
	}
	cfg.runCloudflare = func(_ context.Context, cfg webload.CloudflareConfig, f, v string) (result.Check, error) {
		if cfg.Token != token || cfg.DialTimeout != time.Second || v != "example" {
			t.Error("Cloudflare did not receive the original token, dial timeout and version")
		}
		return record(webload.CloudflareID, f)
	}
	cfg.runLibreSpeed = func(_ context.Context, cfg webload.LibreSpeedConfig, f, v string) (result.Check, error) {
		if cfg.ServerURL != libreServer || cfg.DialTimeout != time.Second || v != "example" {
			t.Errorf("LibreSpeed got %q, timeout %v, version %q", cfg.ServerURL, cfg.DialTimeout, v)
		}
		return record(webload.LibreSpeedID, f)
	}
	p, err := cfg.Plan(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	p.settle = settle
	for i, c := range p.open {
		if c.id == extern.OoklaID || c.id == extern.Iperf3ID {
			p.open[i].run = func(_ context.Context, f, _ string) (result.Check, error) {
				return record(c.id, f)
			}
		}
	}
	checks, err := Check(t.Context(), p, "example")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"tcp-load", "ndt7 ipv4", "ndt7 ipv6", "cloudflare ipv4", "cloudflare ipv6", "librespeed ipv4", "librespeed ipv6",
		"ookla ", "iperf3 ipv4", "iperf3 ipv6"}
	if !slices.Equal(order, want) {
		t.Errorf("measurement order: %v", order)
	}
	var rows []string
	for _, c := range checks[len(checks)-len(want)+1:] {
		rows = append(rows, c.ID+" "+c.Path.Family)
	}
	if !slices.Equal(rows, want[1:]) {
		t.Errorf("last rows: %v", rows)
	}
}

func TestIperf3Flag(t *testing.T) {
	for _, addr := range []string{"", "-4", "-R:5201", "[-R]:80", "host name", "host\tname", "host\x00", "host\u00a0name",
		"[fe80::1%bad\nzone]:1", ":80", "host:", "host:0", "host:65536", "host:-1", "host:x", "host:1:2"} {
		var cfg Config
		fs := flag.NewFlagSet("check", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfg.RegisterFlags(fs)
		if err := fs.Parse([]string{"-iperf3", addr}); err == nil {
			t.Errorf("accepted -iperf3 %q", addr)
		}
	}
	var config *i18n.Error
	if err := parsed(t, true, "-only", "iperf3").Validate(); !errors.As(err, &config) || config.Key != "config.runner.iperf_server" {
		t.Errorf("missing server: %v", err)
	}
	for arg, want := range map[string]string{
		"speed.example": "speed.example:5201", "speed.example:1": "speed.example:1", "192.0.2.1:65535": "192.0.2.1:65535",
		"2001:db8::1": "[2001:db8::1]:5201", "[2001:db8::1]": "[2001:db8::1]:5201", "[2001:db8::1]:1234": "[2001:db8::1]:1234",
	} {
		cfg := parsed(t, true, "-iperf3", arg)
		if err := cfg.Validate(); err != nil || cfg.iperf3.String() != want {
			t.Errorf("%q gave %q, %v; want %q", arg, cfg.iperf3.String(), err, want)
		}
	}
}

func TestExternalDisclosures(t *testing.T) {
	p, err := parsed(t, true, "-only", "ookla", "-iperf3", "192.0.2.8").Plan(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	notices := p.Notice()
	for _, lang := range i18n.Supported {
		cat, _ := i18n.Load(lang)
		var lines []string
		for _, notice := range notices {
			lines = append(lines, report.Message(cat, notice))
		}
		if len(lines) != 3 || !strings.Contains(lines[0], "4500") ||
			!strings.Contains(lines[1], "https://www.speedtest.net/about/privacy") ||
			!strings.Contains(lines[1], "1–2 GB") || !strings.Contains(lines[1], "speedtest") ||
			!strings.Contains(lines[2], "10") || !strings.Contains(lines[2], "2500 MB") {
			t.Errorf("%s disclosures: %v", lang, lines)
		}
	}
}

func TestExternalSkipReasons(t *testing.T) {
	for _, tt := range []struct {
		args []string
		v6   bool
		want []string
	}{
		{nil, true, []string{"ookla:check.ookla_not_named", "iperf3:check.iperf3_not_named", "iperf3:check.iperf3_not_named"}},
		{[]string{"-only", "dns", "-family", "4"}, true, []string{"ookla:check.not_selected", "iperf3:check.not_selected"}},
		{[]string{"-only", "ookla", "-iperf3", "v4.example"}, true, []string{"ookla:", "iperf3:ipv4", "iperf3:check.server_without_family"}},
		{[]string{"-only", "ookla", "-family", "6", "-iperf3", "v4.example"}, false, []string{"ookla:", "iperf3:check.server_without_family"}},
		{[]string{"-only", "ookla", "-family", "6", "-iperf3", "[::1]"}, false, []string{"ookla:", "iperf3:ipv6"}},
	} {
		cfg := parsed(t, tt.v6, tt.args...)
		cfg.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		}
		p, err := cfg.Plan(t.Context(), false)
		if err != nil {
			t.Fatal(err)
		}
		p.settle = 0
		for i, c := range p.open {
			if c.id == extern.OoklaID || c.id == extern.Iperf3ID {
				p.open[i].run = func(_ context.Context, f, _ string) (result.Check, error) {
					return result.Check{ID: c.id, Status: result.Pass, Path: result.Path{Family: f}}, nil
				}
			}
		}
		checks, err := p.appendOpen(t.Context(), nil, "test", false, &runSteps{total: p.Steps()})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, c := range checks {
			if c.ID != extern.OoklaID && c.ID != extern.Iperf3ID {
				continue
			}
			reason := c.Path.Family
			if c.Status == result.Skip {
				reason = c.Warnings[0].Key
				if c.ID == extern.Iperf3ID && c.Path.Node != cfg.iperf3.String() {
					t.Errorf("skipped path: %+v", c.Path)
				}
			}
			got = append(got, c.ID+":"+reason)
		}
		if !slices.Equal(tt.want, got) {
			t.Errorf("%v: %v, want %v", tt.args, got, tt.want)
		}
	}
}
