package runner

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/probe/ndt7"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/store"
)

// want names the skip reason for each family in order, or "" for a measured result.
func assertNDT7Rows(t *testing.T, p Plan, want ...string) {
	t.Helper()
	p.settle = 0
	rows, err := p.appendNDT7(t.Context(), nil, "test", false)
	if err != nil || len(rows) != len(want) {
		t.Fatalf("ndt7 rows: %+v, %v", rows, err)
	}
	for i, c := range rows {
		f := p.Families()[i]
		if c.ID != ndt7.ID || c.MethodVersion != ndt7.MethodVersion || c.Path != (result.Path{Family: f, Protocol: "tcp"}) {
			t.Fatalf("unexpected ndt7 row: %+v", c)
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
			assertNDT7Rows(t, p, tt.rows...)
			if tt.offers {
				p.DeclineMLab()
				if p.OffersMLab() || p.RunsMLab() || p.Stress() != tt.stress || len(p.Notice()) != 1 {
					t.Fatal("declined M-Lab still included in the confirmation")
				}
				want := slices.Clone(tt.rows)
				for i, key := range want {
					if key == "" {
						want[i] = "check.mlab_declined"
					}
				}
				assertNDT7Rows(t, p, want...)
			}
		})
	}
}

func TestMLabDailyLimit(t *testing.T) {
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
	pass := check(ndt7.ID, "mlab", result.Pass)
	save("old1", 25*time.Hour, pass)
	save("both", 23*time.Hour, pass, check(ndt7.ID, "mlab", result.Warn))
	save("fail", time.Hour, check(ndt7.ID, "mlab", result.Error), check(ndt7.ID, "mlab", result.Skip),
		check(ndt7.ID, "custom", result.Pass), check("tcp-load", "mlab", result.Pass))
	cfg := parsed(t, true, "-only", "ndt7")
	cfg.savedSince = func(since time.Time) ([]result.Run, error) { return store.Since(dir, since) }
	plan := func(cfg Config, interactive bool, stress int) Plan {
		t.Helper()
		p, err := cfg.Plan(t.Context(), interactive)
		if err != nil || p.Stress() != stress {
			t.Fatalf("stress %d, %v; want %d", p.Stress(), err, stress)
		}
		return p
	}
	p := plan(cfg, false, 1)
	assertNDT7Rows(t, p, "", "check.open_daily")
	if n := p.Notice(); len(n) != 2 || n[0].Params["mb"] != int64(6000) {
		t.Errorf("notice for one remaining test: %+v", n)
	}
	v6 := cfg
	v6.outbound = func(_ context.Context, family string) (netenv.Route, error) {
		if family == "ipv4" {
			return netenv.Route{}, netenv.ErrNoRoute
		}
		return netenv.Route{}, nil
	}
	assertNDT7Rows(t, plan(v6, false, 1), "check.open_no_family", "")
	save("last", time.Minute, check(ndt7.ID, "mlab", result.Invalid))
	p = plan(cfg, false, 0)
	assertNDT7Rows(t, p, "check.open_daily", "check.open_daily")
	if p.RunsMLab() || len(p.Notice()) != 1 || p.Notice()[0].Params["mb"] != int64(0) {
		t.Fatal("exhausted limit still announces M-Lab traffic")
	}
	unreadable := errors.New("cannot read results directory")
	cfg.savedSince = func(time.Time) ([]result.Run, error) { return nil, unreadable }
	if _, err := cfg.Plan(t.Context(), false); !errors.Is(err, unreadable) {
		t.Fatalf("Plan with unreadable history: %v", err)
	}
	assertNDT7Rows(t, plan(cfg, true, 2), "", "")
	cfg.outbound = func(context.Context, string) (netenv.Route, error) { return netenv.Route{}, netenv.ErrNoRoute }
	assertNDT7Rows(t, plan(cfg, false, 0), "check.open_no_family", "check.open_no_family")
}

func TestNDT7CustomFamilies(t *testing.T) {
	for _, tt := range []struct {
		server string
		v6     bool
		addrs  []netip.Addr
		err    error
		rows   []string
	}{
		{"ws://192.0.2.8:80", true, nil, nil, []string{"", "check.server_without_family"}},
		{"ws://[2001:db8::2]", true, nil, nil, []string{"check.server_without_family", ""}},
		{"wss://speed.example", true, []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.8")}, nil, []string{"", "check.server_without_family"}},
		{"wss://speed.example", true, []netip.Addr{netip.MustParseAddr("2001:db8::2")}, nil, []string{"check.server_without_family", ""}},
		{"wss://speed.example", true, nil, errors.New("DNS failed"), []string{"", ""}},
		{"ws://192.0.2.8", false, nil, nil, []string{"", "check.open_no_family"}},
	} {
		t.Run(tt.server, func(t *testing.T) {
			cfg := parsed(t, tt.v6, "-ndt7-server", tt.server, "-only", "ndt7")
			cfg.savedSince = func(time.Time) ([]result.Run, error) { return nil, errors.New("custom server read M-Lab history") }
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
			assertNDT7Rows(t, p, tt.rows...)
			if p.RunsMLab() || p.OffersMLab() || len(p.Notice()) != 1 {
				t.Fatal("custom server got an M-Lab disclosure")
			}
		})
	}
}

func TestNDT7Notice(t *testing.T) {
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
		p          Plan
		mb, gbit   int64
		stress     int
		disclosure bool
	}{
		{plan(), 12000, 6500, 0, true},
		{plan("-mlab", "-node", node), base["mb"].(int64) + 12000, base["gbit_mb"].(int64) + 6500, 5, true},
		{plan("-ndt7-server", "ws://192.0.2.9", "-node", node), base["mb"].(int64) + 6000, base["gbit_mb"].(int64) + 3250, 4, false},
	} {
		n := tt.p.Notice()
		if tt.p.Stress() != tt.stress || n[0].Key != "load.notice" || n[0].Params["mb"] != tt.mb || n[0].Params["gbit_mb"] != tt.gbit {
			t.Errorf("stress %d, traffic %v; want %d, %d/%d MB", tt.p.Stress(), n, tt.stress, tt.mb, tt.gbit)
		}
		if tt.disclosure {
			if len(n) != 2 || n[1].Key != "mlab.notice" || n[1].Params["mb"] != int64(6000) || n[1].Params["gbit_mb"] != int64(3250) {
				t.Errorf("missing M-Lab notice and per-family traffic: %v", n)
			}
		} else if len(n) != 1 {
			t.Errorf("unexpected extra notices: %v", n)
		}
	}
}

func TestCheckSettlesBeforeNDT7(t *testing.T) {
	const server = "ws://speed.example:8080"
	cfg := parsed(t, true, "-only", "tcp-load", "-node", invite("192.0.2.10:7443"),
		"-ndt7-server", server, "-dial-timeout", "1s")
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
	cfg.runNDT7 = func(_ context.Context, cfg ndt7.Config, f, v string) (result.Check, error) {
		if cfg.ServerURL != server || cfg.DialTimeout != time.Second || v != "example" {
			t.Errorf("ndt7 got %q, timeout %v, version %q", cfg.ServerURL, cfg.DialTimeout, v)
		}
		if elapsed := time.Since(last); elapsed < settle {
			t.Errorf("ndt7 %s started %v after the previous load, want at least %v", f, elapsed, settle)
		}
		order = append(order, "ndt7 "+f)
		last = time.Now()
		return result.Check{ID: ndt7.ID, Status: result.Pass, Path: result.Path{Family: f}}, nil
	}
	p, err := cfg.Plan(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	p.settle = settle
	checks, err := Check(t.Context(), p, "example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "tcp-load,ndt7 ipv4,ndt7 ipv6" {
		t.Errorf("measurement order: %v", order)
	}
	lastRows := checks[len(checks)-2:]
	if lastRows[0].ID != ndt7.ID || lastRows[0].Path.Family != "ipv4" || lastRows[1].ID != ndt7.ID || lastRows[1].Path.Family != "ipv6" {
		t.Errorf("last rows: %+v", lastRows)
	}
}
