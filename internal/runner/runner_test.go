package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/probe/baseline"
	"github.com/Lynthar/ConnVerifier/internal/probe/dns"
	"github.com/Lynthar/ConnVerifier/internal/probe/extern"
	"github.com/Lynthar/ConnVerifier/internal/probe/gateway"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/probe/nat"
	"github.com/Lynthar/ConnVerifier/internal/probe/ndt7"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/portmap"
	"github.com/Lynthar/ConnVerifier/internal/probe/udpload"
	"github.com/Lynthar/ConnVerifier/internal/probe/webload"
	"github.com/Lynthar/ConnVerifier/internal/progress"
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
	cfg.outbound = func(_ context.Context, f string) (netenv.Route, error) {
		if f == "ipv6" && !v6 {
			return netenv.Route{}, netenv.ErrNoRoute
		}
		return netenv.Route{Family: f, Kind: netenv.KindWired}, nil
	}
	cfg.savedSince = func(time.Time) ([]result.Run, error) { return nil, nil }
	cfg.runNDT7 = passingOpen[ndt7.Config](ndt7.ID, ndt7.MethodVersion)
	cfg.runCloudflare = passingOpen[webload.CloudflareConfig](webload.CloudflareID, webload.MethodVersion)
	cfg.runLibreSpeed = passingOpen[webload.LibreSpeedConfig](webload.LibreSpeedID, webload.MethodVersion)
	cfg.runNAT = passingNAT
	cfg.runPortmap = func(_ context.Context, pc portmap.Config) result.Check {
		return result.Check{ID: portmap.ID, MethodVersion: portmap.MethodVersion, Status: result.Pass,
			Path: result.Path{Family: "ipv4", Protocol: "udp+tcp"}, Params: map[string]any{"observed": pc.Observed.String()}}
	}
	return cfg
}

// passingNAT returns the checks nc names, passing, on inv's family.
func passingNAT(_ context.Context, nc nat.Config, inv protocol.Invite, _ string) ([]result.Check, error) {
	var out []result.Check
	for _, c := range []struct {
		id string
		on bool
	}{{nat.PMTUID, nc.PMTU}, {nat.NATID, nc.NAT}, {nat.InboundID, nc.Inbound}} {
		if c.on {
			out = append(out, result.Check{ID: c.id, MethodVersion: nat.MethodVersion, Status: result.Pass,
				Path: result.Path{Node: inv.Addrs[0], Family: nodeclient.Family(inv.Addrs[0]), Protocol: "udp"},
				Node: &result.NodeReport{ObservedAddr: "203.0.113.5:40000"}})
		}
	}
	return out, nil
}

func passingOpen[C any](id string, methodVersion int) openProbe[C] {
	return func(_ context.Context, _ C, family, _ string) (result.Check, error) {
		return result.Check{ID: id, MethodVersion: methodVersion, Status: result.Pass,
			Path: result.Path{Family: family, Protocol: "tcp"}}, nil
	}
}

func invite(addrs ...string) string {
	return protocol.Invite{Label: "example", Addrs: addrs}.Encode()
}

type wantStep struct {
	family string
	checks []string
}

func onFamily(family string, ids ...string) wantStep { return wantStep{family, ids} }

// nodeSteps are a full plan's node steps on both families, with pmtu and nat
// sharing a session when withNAT.
func nodeSteps(withNAT bool) []wantStep {
	var steps []wantStep
	for _, f := range []string{"ipv4", "ipv6"} {
		steps = append(steps, onFamily(f, baseline.UDPID, baseline.TCPID))
		if withNAT {
			steps = append(steps, onFamily(f, nat.PMTUID, nat.NATID))
		}
		steps = append(steps, onFamily(f, load.TCPID), onFamily(f, load.QUICID), onFamily(f, udpload.ID))
	}
	return steps
}

// assertSteps matches each planned start and each returned row in event order.
func assertSteps(t *testing.T, checks []result.Check, got []progress.Event, steps []wantStep) {
	t.Helper()
	var want []progress.Event
	for i, s := range steps {
		want = append(want, progress.Event{Kind: progress.Begin, Family: s.family, Checks: s.checks, Step: i + 1, Steps: len(steps)})
		for _, id := range s.checks {
			first := len(want)
			for _, c := range checks {
				if c.ID == id && (s.family == "" || c.Path.Family == s.family) {
					want = append(want, progress.Event{Kind: progress.End, Check: id, Family: c.Path.Family, Status: c.Status})
				}
			}
			if len(want) == first {
				t.Fatalf("step %d has no result for %s on %s", i+1, id, s.family)
			}
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("events: %+v\nwant: %+v", got, want)
	}
}

// runWithProgress compares the JSON from the same fake probes with and without a receiver.
func runWithProgress(t *testing.T, run func(context.Context) ([]result.Check, error), steps ...wantStep) []result.Check {
	t.Helper()
	var events []progress.Event
	ctx := progress.With(t.Context(), func(e progress.Event) { events = append(events, e) })
	var checks []result.Check
	var encoded [2][]byte
	for i, ctx := range []context.Context{t.Context(), ctx} {
		var err error
		if checks, err = run(ctx); err != nil {
			t.Fatal(err)
		}
		if encoded[i], err = json.Marshal(checks); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(encoded[0], encoded[1]) {
		t.Fatalf("checks without progress: %s\nwith progress: %s", encoded[0], encoded[1])
	}
	assertSteps(t, checks, events, steps)
	return checks
}

func TestSelection(t *testing.T) {
	t.Setenv(webload.CloudflareTokenEnv, "example-token")
	v4 := invite("192.0.2.10:7443")
	defaults := []string{"gateway", "dns", "udp-baseline", "tcp-baseline", "pmtu", "nat", "tcp-load", "quic-load", "udp-load"}
	withInbound := []string{"gateway", "dns", "udp-baseline", "tcp-baseline", "pmtu", "nat", "inbound", "tcp-load", "quic-load", "udp-load"}
	tests := []struct {
		args  []string
		valid bool
		runs  []string
		loads int
	}{
		{[]string{"-node", v4}, true, defaults, 2},
		{[]string{"-only", "udp-baseline", "-node", v4}, true, []string{"udp-baseline", "tcp-baseline"}, 0},
		{[]string{"-only", " tcp-load , quic-load ", "-node", v4}, true, []string{"tcp-load", "quic-load"}, 2},
		{[]string{"-only", "quic-load,", "-node", v4}, true, []string{"quic-load"}, 1},
		{[]string{"-only", "tcp-load,ports", "-node", v4}, false, nil, 0},
		{[]string{"-only", "TCP-load", "-node", v4}, false, nil, 0},
		{nil, true, defaults, 0},
		{[]string{"-only", "gateway,tcp-load"}, true, []string{"gateway", "tcp-load"}, 0},
		{[]string{"-only", "dns"}, true, []string{"dns"}, 0},
		{[]string{"-only", "udp-baseline,tcp-load"}, false, nil, 0},
		{[]string{"-only", "gateway", "-node", "cvi1_not-an-invite"}, false, nil, 0},
		{[]string{"-mlab", "-node", v4}, true, append(defaults, "ndt7"), 2},
		{[]string{"-only", "ndt7"}, true, []string{"ndt7"}, 0},
		{[]string{"-only", "tcp-load", "-mlab"}, true, []string{"tcp-load", "ndt7"}, 0},
		{[]string{"-only", "dns", "-ndt7-server", "ws://test.example"}, true, []string{"dns", "ndt7"}, 0},
		{[]string{"-ndt7-server", "wss://test.example"}, true, append(defaults, "ndt7"), 0},
		{[]string{"-mlab", "-ndt7-server", "wss://test.example"}, false, nil, 0},
		{[]string{"-ndt7-server", "https://test.example"}, false, nil, 0},
		{[]string{"-cloudflare"}, true, append(defaults, "cloudflare"), 0},
		{[]string{"-librespeed"}, true, append(defaults, "librespeed"), 0},
		{[]string{"-librespeed-server", "https://test.example/backend"}, true, append(defaults, "librespeed"), 0},
		{[]string{"-librespeed-server", "ws://test.example"}, false, nil, 0},
		{[]string{"-librespeed-server", "https://test.example/backend?x=1"}, false, nil, 0},
		{[]string{"-only", "librespeed"}, true, []string{"librespeed"}, 0},
		{[]string{"-only", "cloudflare,librespeed"}, true, []string{"cloudflare", "librespeed"}, 0},
		{[]string{"-only", "tcp-load", "-cloudflare", "-librespeed"}, true, []string{"tcp-load", "cloudflare", "librespeed"}, 0},
		{[]string{"-only", "dns", "-librespeed", "-librespeed-server", "http://test.example"}, true, []string{"dns", "librespeed"}, 0},
		{[]string{"-ookla"}, true, append(defaults, "ookla"), 0},
		{[]string{"-only", "ookla"}, true, []string{"ookla"}, 0},
		{[]string{"-only", "iperf3"}, false, nil, 0},
		{[]string{"-only", "iperf3", "-iperf3", "speed.example:15201"}, true, []string{"iperf3"}, 0},
		{[]string{"-only", "tcp-load", "-ookla", "-iperf3", "speed.example"}, true, []string{"tcp-load", "ookla", "iperf3"}, 0},
		{[]string{"-inbound", "-node", v4}, true, withInbound, 2},
		{[]string{"-inbound-port", "8080", "-node", v4}, true, withInbound, 2},
		{[]string{"-inbound-port", "70000", "-node", v4}, false, nil, 0},
		{[]string{"-only", "inbound", "-node", v4}, true, []string{"inbound"}, 0},
		{[]string{"-only", "pmtu", "-node", v4}, true, []string{"pmtu"}, 0},
		{[]string{"-lan"}, true, append(slices.Clone(defaults[:9]), "portmap"), 0},
		{[]string{"-only", "portmap"}, true, []string{"portmap"}, 0},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			cfg := parsed(t, true, tt.args...)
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
			p, err := cfg.Plan(t.Context(), false)
			if err != nil || !slices.Equal(runs, tt.runs) || p.Loads() != tt.loads {
				t.Fatalf("runs %v and %d loads (%v), want %v and %d", runs, p.Loads(), err, tt.runs, tt.loads)
			}
		})
	}
}

func TestCloudflareNeedsToken(t *testing.T) {
	t.Setenv(webload.CloudflareTokenEnv, "")
	for _, args := range [][]string{{"-cloudflare"}, {"-only", "cloudflare"}} {
		var config *i18n.Error
		if err := parsed(t, true, args...).Validate(); !errors.As(err, &config) || config.Key != "config.runner.cloudflare_token" || config.Params["env"] != webload.CloudflareTokenEnv {
			t.Errorf("%v: got %v, want the name of the missing token variable", args, err)
		}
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
			p, err := parsed(t, tt.v6, tt.args...).Plan(t.Context(), false)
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
	p, err := parsed(t, true, "-only", "udp-baseline,tcp-load").Plan(t.Context(), false)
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
		"pmtu:check.not_selected", "nat:check.not_selected", "inbound:check.not_selected",
		"tcp-load:check.no_invite", "quic-load:check.not_selected", "udp-load:check.not_selected", "portmap:check.not_selected",
		"ndt7:check.not_selected", "ndt7:check.not_selected",
		"cloudflare:check.not_selected", "cloudflare:check.not_selected",
		"librespeed:check.not_selected", "librespeed:check.not_selected",
		"ookla:check.not_selected", "iperf3:check.not_selected", "iperf3:check.not_selected",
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

func TestCheckNDT7WithoutReachableNode(t *testing.T) {
	for _, tt := range []struct {
		node   string
		status result.Status
	}{
		{"", result.Skip},
		{invite("node.example:7443"), result.Error},
	} {
		cfg := parsed(t, true, "-only", "tcp-load,ndt7", "-node", tt.node)
		p, err := cfg.Plan(t.Context(), false)
		if err != nil {
			t.Fatal(err)
		}
		p.settle = 0
		checks := runWithProgress(t, func(ctx context.Context) ([]result.Check, error) {
			return Check(ctx, p, "test")
		}, onFamily("ipv4", ndt7.ID), onFamily("ipv6", ndt7.ID))
		var got []string
		for _, c := range checks {
			if c.ID == load.TCPID && c.Status == result.Error && (c.Error == nil || c.Error.Key != "session.error.node_unreachable") {
				t.Fatalf("tcp-load %s %+v, want the node unreachable", c.Status, c.Error)
			}
			got = append(got, c.ID+":"+string(c.Status))
		}
		want := []string{"gateway:SKIP", "gateway:SKIP", "dns:SKIP", "dns:SKIP", "udp-baseline:SKIP", "tcp-baseline:SKIP",
			"pmtu:SKIP", "nat:SKIP", "inbound:SKIP",
			"tcp-load:" + string(tt.status), "quic-load:SKIP", "udp-load:SKIP", "portmap:SKIP", "ndt7:PASS", "ndt7:PASS",
			"cloudflare:SKIP", "cloudflare:SKIP", "librespeed:SKIP", "librespeed:SKIP", "ookla:SKIP", "iperf3:SKIP", "iperf3:SKIP"}
		if !slices.Equal(got, want) {
			t.Fatalf("checks %v, want %v", got, want)
		}
	}
}

func fakeNodeChecks(t *testing.T, cfg *Config) {
	t.Helper()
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
			if (id == load.TCPID && len(earlier) != 5) || (id == load.QUICID && len(earlier) != 6) {
				t.Errorf("%s on %s was given %d checks", id, f, len(earlier))
			}
			return row(id, inv, result.Pass), nil
		}
	}
	cfg.runLoad, cfg.runQUIC = fake(load.TCPID), fake(load.QUICID)
	cfg.runUDP = func(_ context.Context, _ udpload.Config, inv protocol.Invite, _ string, earlier []result.Check) (result.Check, error) {
		if len(earlier) != 7 || earlier[6].ID != load.QUICID || earlier[6].Path.Family != nodeclient.Family(inv.Addrs[0]) {
			t.Errorf("udp-load on %s was given %d checks", nodeclient.Family(inv.Addrs[0]), len(earlier))
		}
		return row(udpload.ID, inv, result.Pass), nil
	}
}

// Each family runs its baselines, then its loads; a load is given only its own
// family's checks — an IPv6 load must not take IPv4's idle round trips — and a
// family this host cannot reach the node on is SKIP.
func TestCheckFamilies(t *testing.T) {
	cfg := parsed(t, true, "-only", "udp-baseline,tcp-load,quic-load,udp-load", "-node", invite("192.0.2.10:7443", "[2001:db8::10]:7443", "192.0.2.11:7443"))
	fakeNodeChecks(t, &cfg)
	p, err := cfg.Plan(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	p.settle = 0
	checks := runWithProgress(t, func(ctx context.Context) ([]result.Check, error) {
		return Check(ctx, p, "test")
	}, nodeSteps(false)...)
	var got []string
	for _, c := range checks[4:] { // after the gateway and DNS rows
		got = append(got, c.Path.Family+"/"+c.ID+":"+string(c.Status)+"@"+c.Path.Node)
	}
	want := []string{
		"ipv4/udp-baseline:PASS@192.0.2.10:7443", "ipv4/tcp-baseline:PASS@192.0.2.10:7443",
		"ipv4/pmtu:SKIP@192.0.2.10:7443", "ipv4/nat:SKIP@192.0.2.10:7443", "ipv4/inbound:SKIP@192.0.2.10:7443",
		"ipv4/tcp-load:PASS@192.0.2.10:7443", "ipv4/quic-load:PASS@192.0.2.10:7443", "ipv4/udp-load:PASS@192.0.2.10:7443",
		"ipv6/udp-baseline:ERROR@[2001:db8::10]:7443", "ipv6/tcp-baseline:ERROR@[2001:db8::10]:7443",
		"ipv6/pmtu:SKIP@[2001:db8::10]:7443", "ipv6/nat:SKIP@[2001:db8::10]:7443", "ipv6/inbound:SKIP@[2001:db8::10]:7443",
		"ipv6/tcp-load:PASS@[2001:db8::10]:7443", "ipv6/quic-load:PASS@[2001:db8::10]:7443", "ipv6/udp-load:PASS@[2001:db8::10]:7443",
		"ipv4/portmap:SKIP@",
		"ipv4/ndt7:SKIP@", "ipv6/ndt7:SKIP@",
		"ipv4/cloudflare:SKIP@", "ipv6/cloudflare:SKIP@", "ipv4/librespeed:SKIP@", "ipv6/librespeed:SKIP@",
		"/ookla:SKIP@", "ipv4/iperf3:SKIP@", "ipv6/iperf3:SKIP@",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("checks\n%v\nwant\n%v", got, want)
	}

	// The same invite on a host without IPv6: that family's checks are SKIP and say why.
	cfg = parsed(t, false, "-only", "tcp-load", "-node", invite("192.0.2.10:7443", "[2001:db8::10]:7443"))
	fakeNodeChecks(t, &cfg)
	p, _ = cfg.Plan(t.Context(), false)
	checks = runWithProgress(t, func(ctx context.Context) ([]result.Check, error) {
		return Check(ctx, p, "test")
	}, onFamily("ipv4", load.TCPID))
	i := slices.IndexFunc(checks, func(c result.Check) bool { return c.ID == load.TCPID && c.Path.Family == "ipv6" })
	if i < 0 || checks[i].Status != result.Skip || len(checks[i].Warnings) != 1 || checks[i].Warnings[0].Key != "check.no_family" || checks[i].Warnings[0].Params["family"] != "ipv6" {
		t.Fatalf("expected IPv6 tcp-load to be skipped for want of a route: %+v", checks)
	}
}

func TestCheckProgressFullPlan(t *testing.T) {
	t.Setenv(webload.CloudflareTokenEnv, "example-token")
	t.Setenv("PATH", t.TempDir()) // external tools report UNSUPPORTED
	cfg := parsed(t, true, "-node", invite("192.0.2.10:7443", "[2001:db8::10]:7443"),
		"-mlab", "-cloudflare", "-librespeed", "-ookla", "-iperf3", "speed.example")
	fakeNodeChecks(t, &cfg)
	p, err := cfg.Plan(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	var events []progress.Event
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // the local checks can read the host configuration but send no probes
	ctx = progress.With(ctx, func(e progress.Event) { events = append(events, e) })
	checks, err := Check(ctx, p, "test")
	if err != nil {
		t.Fatal(err)
	}
	steps := []wantStep{onFamily("ipv4", gateway.ID), onFamily("ipv6", gateway.ID), onFamily("ipv4", dns.ID), onFamily("ipv6", dns.ID)}
	steps = append(steps, nodeSteps(true)...)
	for _, id := range []string{ndt7.ID, webload.CloudflareID, webload.LibreSpeedID} {
		steps = append(steps, onFamily("ipv4", id), onFamily("ipv6", id))
	}
	steps = append(steps, onFamily("", extern.OoklaID), onFamily("ipv4", extern.Iperf3ID), onFamily("ipv6", extern.Iperf3ID))
	assertSteps(t, checks, events, steps)
}

// With no route to the node on any family the invite has, the node is out of
// reach: each node check selected is ERROR, not SKIP, so the exit status says so.
func TestCheckNoRoute(t *testing.T) {
	p, err := parsed(t, false, "-only", "udp-baseline,tcp-load", "-node", invite("[2001:db8::10]:7443")).Plan(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	checks := runWithProgress(t, func(ctx context.Context) ([]result.Check, error) {
		return Check(ctx, p, "test")
	})
	var got []string
	for _, c := range checks[4:] {
		got = append(got, c.Path.Family+"/"+c.ID+":"+string(c.Status))
		if c.Status == result.Error && (c.Error == nil || c.Error.Key != "session.error.node_unreachable") {
			t.Errorf("%s: %+v, want the node unreachable", c.ID, c.Error)
		}
	}
	want := []string{"ipv6/udp-baseline:ERROR", "ipv6/tcp-baseline:ERROR", "ipv6/pmtu:SKIP", "ipv6/nat:SKIP", "ipv6/inbound:SKIP",
		"ipv6/tcp-load:ERROR", "ipv6/quic-load:SKIP", "ipv6/udp-load:SKIP", "ipv4/portmap:SKIP",
		"ipv4/ndt7:SKIP", "ipv6/ndt7:SKIP", "ipv4/cloudflare:SKIP", "ipv6/cloudflare:SKIP", "ipv4/librespeed:SKIP", "ipv6/librespeed:SKIP",
		"/ookla:SKIP", "ipv4/iperf3:SKIP", "ipv6/iperf3:SKIP"}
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
		p, err := cfg.Plan(t.Context(), false)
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
		p, err := cfg.Plan(t.Context(), false)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	udp := plan("udp-load")
	if udp.Loads() != 0 || udp.UDPLoads() != 2 {
		t.Fatalf("%d loads and %d UDP loads", udp.Loads(), udp.UDPLoads())
	}
	n := udp.Notice()[0].Params
	// A gigabit line: five seconds of climbing and five and a half at the top, each way, on two families.
	if gbit := n["gbit_mb"].(int64); gbit < 3600 || gbit > 4400 {
		t.Errorf("on a 1 Gbit/s line %d MB", gbit)
	}
	if most := n["mb"].(int64); most < 16_000 || most > 20_000 {
		t.Errorf("at most %d MB", most)
	}
	both, tcp := plan("tcp-load,udp-load").Notice()[0].Params, plan("tcp-load").Notice()[0].Params
	if both["mb"].(int64) != tcp["mb"].(int64)+n["mb"].(int64) || both["gbit_mb"].(int64) != tcp["gbit_mb"].(int64)+n["gbit_mb"].(int64) {
		t.Errorf("together %v, apart %v and %v", both, tcp, n)
	}
}

// portmap runs after the node checks and compares the router with the IPv4
// address a node saw; -inbound and -lan are confirmed and say what they do.
func TestInboundAndPortmap(t *testing.T) {
	cfg := parsed(t, false, "-only", "nat", "-inbound", "-lan", "-node", invite("192.0.2.10:7443"))
	p, err := cfg.Plan(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, m := range p.Notice() {
		keys = append(keys, m.Key)
	}
	if p.Stress() != 2 || !slices.Contains(keys, "inbound.notice") || !slices.Contains(keys, "portmap.notice") {
		t.Fatalf("stress %d, notice %v", p.Stress(), keys)
	}
	checks := runWithProgress(t, func(ctx context.Context) ([]result.Check, error) {
		return Check(ctx, p, "test")
	}, onFamily("ipv4", nat.NATID, nat.InboundID), onFamily("ipv4", portmap.ID))
	i := slices.IndexFunc(checks, func(c result.Check) bool { return c.ID == portmap.ID })
	if i < 0 || checks[i].Status != result.Pass || checks[i].Params["observed"] != "203.0.113.5" {
		t.Fatalf("portmap: %+v", checks)
	}

	p, _ = parsed(t, true, "-only", "portmap", "-family", "6").Plan(t.Context(), false)
	checks, _ = Check(t.Context(), p, "test")
	if i := slices.IndexFunc(checks, func(c result.Check) bool { return c.ID == portmap.ID }); i < 0 ||
		checks[i].Status != result.Skip || checks[i].Warnings[0].Key != "portmap.skip.no_ipv4" {
		t.Fatalf("portmap on an IPv6-only run: %+v", checks)
	}
}
