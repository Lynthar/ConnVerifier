package runner

import (
	"context"
	"flag"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/ports"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// parsedPorts is the PortsConfig the ports command builds from args, as parsed
// builds the check command's; its run reports every check it is asked for PASS.
func parsedPorts(t *testing.T, v6 bool, args ...string) PortsConfig {
	t.Helper()
	t.Setenv(nodeclient.InviteEnv, "")
	var cfg PortsConfig
	fs := flag.NewFlagSet("ports", flag.ContinueOnError)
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
	cfg.run = func(_ context.Context, _ ports.Config, inv protocol.Invite, _ string, ids []string) ([]result.Check, error) {
		var out []result.Check
		for _, id := range ids {
			out = append(out, result.Check{ID: id, Status: result.Pass, Path: result.Path{Node: inv.Addrs[0], Family: nodeclient.Family(inv.Addrs[0])}})
		}
		return out, nil
	}
	return cfg
}

func statuses(checks []result.Check) []string {
	var out []string
	for _, c := range checks {
		out = append(out, c.ID+"/"+c.Path.Family+":"+string(c.Status))
	}
	return out
}

func TestPortsValidate(t *testing.T) {
	v4 := invite("192.0.2.10:7443")
	for _, tt := range []struct {
		args  []string
		valid bool
	}{
		{[]string{"-node", v4}, true},
		{[]string{"-node", v4, "-only", "udp-ports", "-ports", "1-1024,3074"}, true},
		{[]string{"-node", v4, "-only", "tcp-load"}, false},
		{[]string{"-node", v4, "-ports", "0"}, false},
		{[]string{"-node", v4, "-rate", "0"}, false},
		{[]string{"-node", v4, "-family", "5"}, false},
		{nil, false}, // every port check needs a node
	} {
		if err := parsedPorts(t, true, tt.args...).Validate(); (err == nil) != tt.valid {
			t.Errorf("%v: %v, want valid %v", tt.args, err, tt.valid)
		}
	}
}

func TestPortsRunsEachFamily(t *testing.T) {
	dual := invite("[2001:db8::10]:7443", "192.0.2.10:7443")
	v4, v6 := onFamily("ipv4", ports.TCPID, ports.UDPID), onFamily("ipv6", ports.TCPID, ports.UDPID)
	for _, tt := range []struct {
		name  string
		v6    bool
		args  []string
		want  []string
		steps []wantStep
	}{
		{"dual stack", true, []string{"-node", dual}, []string{"tcp-ports/ipv4:PASS", "udp-ports/ipv4:PASS", "tcp-ports/ipv6:PASS", "udp-ports/ipv6:PASS"}, []wantStep{v4, v6}},
		{"no IPv6 here", false, []string{"-node", dual}, []string{"tcp-ports/ipv4:PASS", "udp-ports/ipv4:PASS", "tcp-ports/ipv6:SKIP", "udp-ports/ipv6:SKIP"}, []wantStep{v4}},
		{"one check", true, []string{"-node", dual, "-only", "udp-ports", "-family", "6"}, []string{"tcp-ports/ipv6:SKIP", "udp-ports/ipv6:PASS"}, []wantStep{onFamily("ipv6", ports.UDPID)}},
		{"no route at all", false, []string{"-node", invite("[2001:db8::10]:7443")}, []string{"tcp-ports/ipv6:ERROR", "udp-ports/ipv6:ERROR"}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, err := parsedPorts(t, tt.v6, tt.args...).Plan(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			checks := runWithProgress(t, func(ctx context.Context) ([]result.Check, error) {
				return Ports(ctx, p, "test")
			}, tt.steps...)
			if got := statuses(checks); !slices.Equal(got, tt.want) || p.Runs() != len(tt.steps) {
				t.Fatalf("%v and %d runs, want %v and %d", got, p.Runs(), tt.want, len(tt.steps))
			}
		})
	}
	if _, err := parsedPorts(t, true, "-node", invite("192.0.2.10:7443"), "-family", "6").Plan(t.Context()); err == nil {
		t.Fatal("-family 6 with an IPv4 invite planned")
	}
}

func TestPortsNoticeCountsWhatRuns(t *testing.T) {
	p, err := parsedPorts(t, false, "-node", invite("[2001:db8::10]:7443", "192.0.2.10:7443"), "-ports", "1-1000").Plan(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	n := p.Notice()
	if n.Key != "ports.notice" || n.Params["families"] != 1 || n.Params["ports"] != 1000 || n.Params["checks"] != 2 {
		t.Fatalf("notice %+v", n)
	}
}
