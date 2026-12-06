package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/probe/baseline"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/udpload"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

func TestConfirm(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		interactive bool
		yes         bool
		want        error
		asked       bool
	}{
		{"yes flag skips the question", "", false, true, nil, false},
		{"interactive y", "y\n", true, false, nil, true},
		{"interactive yes in capitals", "YES\n", true, false, nil, true},
		{"interactive no", "n\n", true, false, ErrDeclined, true},
		{"interactive empty answer", "\n", true, false, ErrDeclined, true},
		{"interactive end of input", "", true, false, ErrDeclined, true},
		{"no terminal and no yes flag", "y\n", false, false, ErrNeedsYes, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out strings.Builder
			err := Confirm(strings.NewReader(tt.input), &out, tt.interactive, tt.yes, "NOTICE", "PROMPT")
			if !errors.Is(err, tt.want) {
				t.Fatalf("Confirm = %v, want %v", err, tt.want)
			}
			if !strings.Contains(out.String(), "NOTICE") {
				t.Fatalf("notice not shown: %q", out.String())
			}
			if asked := strings.Contains(out.String(), "PROMPT"); asked != tt.asked {
				t.Fatalf("prompt shown = %v, want %v", asked, tt.asked)
			}
		})
	}
}

// parsed is the Config the check command builds from args, reaching IPv4 addresses
// and, when v6, IPv6 ones too; host names resolve to nothing.
func parsed(t *testing.T, v6 bool, args ...string) Config {
	t.Helper()
	t.Setenv(nodeclient.InviteEnv, "")
	var cfg Config
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	cfg.RegisterFlags(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	cfg.lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	cfg.route = func(_ context.Context, hostPort string) (netenv.Route, error) {
		if nodeclient.Family(hostPort) == "ipv6" && !v6 {
			return netenv.Route{}, netenv.ErrNoRoute
		}
		return netenv.Route{Family: nodeclient.Family(hostPort), Kind: netenv.KindWired}, nil
	}
	return cfg
}

func invite(addrs ...string) string {
	return protocol.Invite{Label: "example", Addrs: addrs}.Encode()
}

func TestSelection(t *testing.T) {
	v4 := invite("192.0.2.10:7443")
	tests := []struct {
		only, node string
		valid      bool
		runs       []string
		loads      int
	}{
		{"", v4, true, checkIDs, 2},
		{"udp-baseline", v4, true, []string{"udp-baseline", "tcp-baseline"}, 0},
		{" tcp-load , quic-load ", v4, true, []string{"tcp-load", "quic-load"}, 2},
		{"quic-load,", v4, true, []string{"quic-load"}, 1},
		{"tcp-load,ports", v4, false, nil, 0},
		{"TCP-load", v4, false, nil, 0},
		{"", "", true, checkIDs, 0},
		{"gateway,tcp-load", "", true, []string{"gateway", "tcp-load"}, 0},
		{"dns", "", true, []string{"dns"}, 0},
		{"udp-baseline,tcp-load", "", false, nil, 0},
		{"gateway", "cvi1_not-an-invite", false, nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.only+"/"+tt.node, func(t *testing.T) {
			cfg := parsed(t, true, "-only", tt.only, "-node", tt.node)
			if err := cfg.Validate(); (err == nil) != tt.valid {
				t.Fatalf("Validate = %v, want valid %v", err, tt.valid)
			}
			if !tt.valid {
				return
			}
			var runs []string
			for _, id := range checkIDs {
				if cfg.Selected(id) {
					runs = append(runs, id)
				}
			}
			p, err := cfg.Plan(t.Context())
			if err != nil || !slices.Equal(runs, tt.runs) || p.Loads() != tt.loads {
				t.Fatalf("runs %v and %d loads (%v), want %v and %d", runs, p.Loads(), err, tt.runs, tt.loads)
			}
		})
	}
}

// The plan runs the node checks on each family the invite has, IPv4 first, unless
// -family leaves one out; a family this host has no route on is SKIP and not
// counted for the confirmation, unless it has none: then nothing runs at all;
// -family naming one the invite lacks is invalid when nothing but node checks
// would run.
func TestPlanFamilies(t *testing.T) {
	dual, v4 := invite("[2001:db8::10]:7443", "192.0.2.10:7443"), invite("192.0.2.10:7443")
	tests := []struct {
		name     string
		v6       bool
		args     []string
		families []string
		groups   []string // family:skip
		loads    int
		invalid  bool
	}{
		{"dual stack", true, []string{"-node", dual}, []string{"ipv4", "ipv6"}, []string{"ipv4:", "ipv6:"}, 4, false},
		{"no IPv6 here", false, []string{"-node", dual}, []string{"ipv4", "ipv6"}, []string{"ipv4:", "ipv6:check.no_family"}, 2, false},
		{"no IPv6 here, IPv6 invite", false, []string{"-node", invite("[2001:db8::10]:7443")}, []string{"ipv4", "ipv6"}, []string{"ipv6:"}, 0, false},
		{"-family 4", true, []string{"-node", dual, "-family", "4"}, []string{"ipv4"}, []string{"ipv4:"}, 2, false},
		{"-family 6", true, []string{"-node", dual, "-family", "6"}, []string{"ipv6"}, []string{"ipv6:"}, 2, false},
		{"single stack", true, []string{"-node", v4}, []string{"ipv4", "ipv6"}, []string{"ipv4:"}, 2, false},
		{"-family 6, IPv4 invite", true, []string{"-node", v4, "-family", "6"}, []string{"ipv6"}, []string{"ipv6:check.invite_without_family"}, 0, false},
		{"-family 6, IPv4 invite, node checks only", true, []string{"-node", v4, "-family", "6", "-only", "tcp-load"}, nil, nil, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := parsed(t, tt.v6, tt.args...).Plan(t.Context())
			if (err != nil) != tt.invalid {
				t.Fatalf("Plan: %v, want invalid %v", err, tt.invalid)
			}
			if tt.invalid {
				return
			}
			var groups []string
			for _, g := range p.groups {
				groups = append(groups, g.family+":"+g.skip)
			}
			if !slices.Equal(p.Families(), tt.families) || !slices.Equal(groups, tt.groups) || p.Loads() != tt.loads {
				t.Fatalf("families %v, groups %v, %d loads; want %v, %v, %d", p.Families(), groups, p.Loads(), tt.families, tt.groups, tt.loads)
			}
		})
	}
}

// Without an invite, check runs what needs no node and says why the rest did not.
func TestCheckWithoutInvite(t *testing.T) {
	p, err := parsed(t, true, "-only", "udp-baseline,tcp-load").Plan(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	checks, err := Check(t.Context(), p, "test")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"gateway:check.not_selected", "gateway:check.not_selected", "dns:check.not_selected", "dns:check.not_selected",
		"udp-baseline:check.no_invite", "tcp-baseline:check.no_invite",
		"tcp-load:check.no_invite", "quic-load:check.not_selected", "udp-load:check.not_selected",
	}
	if got := skips(t, checks); !slices.Equal(got, want) {
		t.Fatalf("checks %v, want %v", got, want)
	}
}

// skips lists checks as id:reason; each must be SKIP with one reason.
func skips(t *testing.T, checks []result.Check) []string {
	t.Helper()
	var got []string
	for _, c := range checks {
		if c.Status != result.Skip || len(c.Warnings) != 1 {
			t.Fatalf("%s: %s %v, want SKIP with one reason", c.ID, c.Status, c.Warnings)
		}
		got = append(got, c.ID+":"+c.Warnings[0].Key)
	}
	return got
}

// An invite whose host names resolve to nothing makes each node check selected an
// ERROR: no session could be asked for.
func TestCheckUnresolved(t *testing.T) {
	p, err := parsed(t, true, "-only", "tcp-load", "-node", invite("node.example:7443")).Plan(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	checks, _ := Check(t.Context(), p, "test")
	var got []string
	for _, c := range checks {
		if c.ID == load.TCPID && (c.Error == nil || c.Error.Key != "session.error.node_unreachable") {
			t.Fatalf("tcp-load %s %+v, want the node unreachable", c.Status, c.Error)
		}
		got = append(got, c.ID+":"+string(c.Status))
	}
	want := []string{"gateway:SKIP", "gateway:SKIP", "dns:SKIP", "dns:SKIP", "udp-baseline:SKIP", "tcp-baseline:SKIP", "tcp-load:ERROR", "quic-load:SKIP", "udp-load:SKIP"}
	if !slices.Equal(got, want) {
		t.Fatalf("checks %v, want %v", got, want)
	}
}

// Each family runs its baselines, then its loads; a load is given only its own
// family's checks — an IPv6 load must not take IPv4's idle round trips — and a
// family this host cannot reach the node on is SKIP.
func TestCheckFamilies(t *testing.T) {
	cfg := parsed(t, false, "-only", "udp-baseline,tcp-load,quic-load,udp-load", "-node", invite("192.0.2.10:7443", "[2001:db8::10]:7443", "192.0.2.11:7443"))
	cfg.route = func(context.Context, string) (netenv.Route, error) { return netenv.Route{}, nil }
	row := func(id string, inv protocol.Invite, s result.Status) result.Check {
		return result.Check{ID: id, Status: s, Path: result.Path{Node: inv.Addrs[0], Family: nodeclient.Family(inv.Addrs[0])}}
	}
	cfg.runBase = func(_ context.Context, _ baseline.Config, inv protocol.Invite, _ string) ([]result.Check, error) {
		s := result.Pass
		if nodeclient.Family(inv.Addrs[0]) == "ipv6" {
			s = result.Error // the IPv4 baselines measured, the IPv6 ones did not
		}
		return []result.Check{row(baseline.UDPID, inv, s), row(baseline.TCPID, inv, s)}, nil
	}
	fake := func(id string) func(context.Context, load.Config, protocol.Invite, string, []result.Check) (result.Check, error) {
		return func(_ context.Context, _ load.Config, inv protocol.Invite, _ string, earlier []result.Check) (result.Check, error) {
			f := nodeclient.Family(inv.Addrs[0])
			for _, c := range earlier {
				if c.Path.Family != f {
					t.Errorf("%s on %s was given %s of %s", id, f, c.ID, c.Path.Family)
				}
			}
			if (id == load.TCPID && len(earlier) != 2) || (id == load.QUICID && len(earlier) != 3) {
				t.Errorf("%s on %s was given %d checks", id, f, len(earlier))
			}
			return row(id, inv, result.Pass), nil
		}
	}
	cfg.runLoad, cfg.runQUIC = fake(load.TCPID), fake(load.QUICID)
	cfg.runUDP = func(_ context.Context, _ udpload.Config, inv protocol.Invite, _ string, earlier []result.Check) (result.Check, error) {
		if len(earlier) != 4 || earlier[3].ID != load.QUICID || earlier[3].Path.Family != nodeclient.Family(inv.Addrs[0]) {
			t.Errorf("udp-load on %s was given %d checks", nodeclient.Family(inv.Addrs[0]), len(earlier))
		}
		return row(udpload.ID, inv, result.Pass), nil
	}
	p, err := cfg.Plan(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	p.settle = 0
	checks, err := Check(t.Context(), p, "test")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range checks[4:] { // after the gateway and DNS rows
		got = append(got, c.Path.Family+"/"+c.ID+":"+string(c.Status)+"@"+c.Path.Node)
	}
	want := []string{
		"ipv4/udp-baseline:PASS@192.0.2.10:7443", "ipv4/tcp-baseline:PASS@192.0.2.10:7443",
		"ipv4/tcp-load:PASS@192.0.2.10:7443", "ipv4/quic-load:PASS@192.0.2.10:7443", "ipv4/udp-load:PASS@192.0.2.10:7443",
		"ipv6/udp-baseline:ERROR@[2001:db8::10]:7443", "ipv6/tcp-baseline:ERROR@[2001:db8::10]:7443",
		"ipv6/tcp-load:PASS@[2001:db8::10]:7443", "ipv6/quic-load:PASS@[2001:db8::10]:7443", "ipv6/udp-load:PASS@[2001:db8::10]:7443",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("checks\n%v\nwant\n%v", got, want)
	}

	// The same invite on a host without IPv6: that family's checks are SKIP and say why.
	cfg = parsed(t, false, "-only", "tcp-load", "-node", invite("192.0.2.10:7443", "[2001:db8::10]:7443"))
	cfg.runLoad = fake(load.TCPID)
	p, _ = cfg.Plan(t.Context())
	checks, _ = Check(t.Context(), p, "test")
	last := checks[len(checks)-3] // before quic-load and udp-load, not selected
	if last.ID != load.TCPID || last.Path.Family != "ipv6" || last.Status != result.Skip || last.Warnings[0].Key != "check.no_family" || last.Warnings[0].Params["family"] != "ipv6" {
		t.Fatalf("IPv6 tcp-load %+v, want SKIP for want of a route", last)
	}
}

// With no route to the node on any family the invite has, the node is out of
// reach: each node check selected is ERROR, not SKIP, so the exit status says so.
func TestCheckNoRoute(t *testing.T) {
	p, err := parsed(t, false, "-only", "udp-baseline,tcp-load", "-node", invite("[2001:db8::10]:7443")).Plan(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	checks, _ := Check(t.Context(), p, "test")
	var got []string
	for _, c := range checks[4:] {
		got = append(got, c.Path.Family+"/"+c.ID+":"+string(c.Status))
		if c.Status == result.Error && (c.Error == nil || c.Error.Key != "session.error.node_unreachable") {
			t.Errorf("%s: %+v, want the node unreachable", c.ID, c.Error)
		}
	}
	want := []string{"ipv6/udp-baseline:ERROR", "ipv6/tcp-baseline:ERROR", "ipv6/tcp-load:ERROR", "ipv6/quic-load:SKIP", "ipv6/udp-load:SKIP"}
	if !slices.Equal(got, want) {
		t.Fatalf("checks %v, want %v", got, want)
	}
}

// A family's checks start only after the last family's load had time to drain;
// after baselines alone they start at once.
func TestCheckSettles(t *testing.T) {
	dual := invite("192.0.2.10:7443", "[2001:db8::10]:7443")
	base := func(_ context.Context, _ baseline.Config, inv protocol.Invite, _ string) ([]result.Check, error) {
		return []result.Check{{ID: baseline.UDPID}, {ID: baseline.TCPID}}, nil
	}
	ld := func(context.Context, load.Config, protocol.Invite, string, []result.Check) (result.Check, error) {
		return result.Check{ID: load.TCPID}, nil
	}
	for _, tt := range []struct {
		only  string
		pause bool
	}{{"tcp-load", true}, {"udp-baseline", false}} {
		cfg := parsed(t, true, "-only", tt.only, "-node", dual)
		cfg.runBase, cfg.runLoad = base, ld
		p, err := cfg.Plan(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		p.settle = 300 * time.Millisecond
		start := time.Now()
		Check(t.Context(), p, "test")
		if paused := time.Since(start) >= p.settle; paused != tt.pause {
			t.Errorf("-only %s: paused %v, want %v", tt.only, paused, tt.pause)
		}
	}
}

// A check left out by -only says so in every language, in two lines of text.
func TestSkippedRenders(t *testing.T) {
	run := result.Run{Checks: []result.Check{skipped("tcp-load", 3, result.Path{Node: "192.0.2.10:7443", Family: "ipv4", Protocol: "tcp"}, "check.not_selected", nil)}}
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := report.Text(&b, run, cat); err != nil {
			t.Fatal(err)
		}
		if out := b.String(); strings.Contains(out, "check.not_selected") || strings.Count(out, "\n") != 2 || !strings.Contains(out, "SKIP") {
			t.Errorf("%s:\n%s", lang, out)
		}
	}
}

// A check left out by -only has the JSON shape of one that ran: objects and
// arrays where a run has them, never null.
func TestSkippedKeepsTheJSONShape(t *testing.T) {
	b, err := json.Marshal(skipped("tcp-load", 3, result.Path{Node: "192.0.2.10:7443", Family: "ipv4", Protocol: "tcp"}, "check.not_selected", nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"params":{}`, `"metrics":[]`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%s lacks %s", b, want)
		}
	}
}

// The confirmation counts the UDP load's traffic with the others': on each family
// it runs on, two directions that climb for ten seconds.
func TestNoticeCountsTheUDPLoad(t *testing.T) {
	plan := func(only string) Plan {
		cfg := parsed(t, false, "-only", only, "-node", invite("192.0.2.10:7443", "[2001:db8::10]:7443"))
		cfg.route = func(context.Context, string) (netenv.Route, error) { return netenv.Route{}, nil }
		p, err := cfg.Plan(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	udp := plan("udp-load")
	if udp.Loads() != 0 || udp.UDPLoads() != 2 {
		t.Fatalf("%d loads and %d UDP loads", udp.Loads(), udp.UDPLoads())
	}
	n := udp.Notice().Params
	// A gigabit line: five seconds of climbing and five and a half at the top, each way, on two families.
	if gbit := n["gbit_mb"].(int64); gbit < 3600 || gbit > 4400 {
		t.Errorf("on a 1 Gbit/s line %d MB", gbit)
	}
	if most := n["mb"].(int64); most < 16_000 || most > 20_000 {
		t.Errorf("at most %d MB", most)
	}
	both, tcp := plan("tcp-load,udp-load").Notice().Params, plan("tcp-load").Notice().Params
	if both["mb"].(int64) != tcp["mb"].(int64)+n["mb"].(int64) || both["gbit_mb"].(int64) != tcp["gbit_mb"].(int64)+n["gbit_mb"].(int64) {
		t.Errorf("together %v, apart %v and %v", both, tcp, n)
	}
}
