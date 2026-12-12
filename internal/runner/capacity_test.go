package runner

import (
	"context"
	"errors"
	"flag"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/probe/capacity"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// parsedCapacity is the CapacityConfig the capacity command builds from args;
// its checks report PASS on the family of the invite they get, after during.
func parsedCapacity(t *testing.T, v6 bool, during func(ctx context.Context, id string), args ...string) CapacityConfig {
	t.Helper()
	t.Setenv(nodeclient.InviteEnv, "")
	var cfg CapacityConfig
	fs := flag.NewFlagSet("capacity", flag.ContinueOnError)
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
	run := func(id string) func(context.Context, capacity.RampConfig, protocol.Invite, string) (result.Check, error) {
		return func(ctx context.Context, _ capacity.RampConfig, inv protocol.Invite, _ string) (result.Check, error) {
			if during != nil {
				during(ctx, id)
			}
			return result.Check{ID: id, Status: result.Pass, Path: result.Path{Node: inv.Addrs[0], Family: nodeclient.Family(inv.Addrs[0])}}, nil
		}
	}
	cfg.runTCP, cfg.runUDP = run(capacity.TCPID), run(capacity.UDPID)
	cfg.runHold = func(context.Context, capacity.Config, string) (result.Check, error) {
		return result.Check{ID: capacity.HoldID, Status: result.Pass, Path: result.Path{Family: "ipv4"}}, nil
	}
	cfg.pause = 30 * time.Millisecond
	return cfg
}

func TestCapacityValidate(t *testing.T) {
	v4 := invite("192.0.2.10:7443")
	for _, tt := range []struct {
		args []string
		key  string // "" when valid
	}{
		{[]string{"-node", v4}, ""},
		{[]string{"-node", v4, "-only", "udp-capacity", "-max", "500", "-rate", "50", "-local-addr", "127.0.0.1"}, ""},
		{[]string{"-node", v4, "-hold", "300", "-heartbeat", "20s", "-duration", "10m"}, ""},
		{[]string{"-node", v4, "-only", "tcp-hold"}, "config.runner.only"},
		{[]string{"-node", v4, "-max", "0"}, "config.capacity.max"},
		{[]string{"-node", v4, "-rate", "0"}, "config.capacity.start_rate"},
		{[]string{"-node", v4, "-family", "5"}, "config.runner.family"},
		{[]string{"-node", v4, "-local-addr", "192.0.2.99"}, "config.capacity.local_addr"},
		{[]string{"-node", v4, "-heartbeat", "20s"}, "config.capacity.hold_flags"},
		{[]string{"-node", v4, "-hold", "300", "-max", "500"}, "config.capacity.ramp_flags"},
		{[]string{"-node", v4, "-hold", "300", "-io-timeout", "0s"}, "config.capacity.io_timeout"},
		{nil, "config.nodeclient.no_invite"},
	} {
		err := parsedCapacity(t, true, nil, tt.args...).Validate()
		var got string
		if e, ok := errors.AsType[*i18n.Error](err); ok {
			got = e.Key
		}
		if (tt.key == "") != (err == nil) || got != tt.key {
			t.Errorf("%v: %v, want %q", tt.args, err, tt.key)
		}
	}
}

func TestCapacityRunsEachFamilyInTurn(t *testing.T) {
	dual := invite("[2001:db8::10]:7443", "192.0.2.10:7443")
	for _, tt := range []struct {
		name  string
		v6    bool
		args  []string
		want  []string
		waits int
	}{
		{"dual stack", true, []string{"-node", dual},
			[]string{"tcp-capacity/ipv4:PASS", "udp-capacity/ipv4:PASS", "tcp-capacity/ipv6:PASS", "udp-capacity/ipv6:PASS"}, 3},
		{"no IPv6 here", false, []string{"-node", dual},
			[]string{"tcp-capacity/ipv4:PASS", "udp-capacity/ipv4:PASS", "tcp-capacity/ipv6:SKIP", "udp-capacity/ipv6:SKIP"}, 1},
		{"one check, one family", true, []string{"-node", dual, "-only", "udp-capacity", "-family", "6"},
			[]string{"tcp-capacity/ipv6:SKIP", "udp-capacity/ipv6:PASS"}, 0},
		{"no route at all", false, []string{"-node", invite("[2001:db8::10]:7443")},
			[]string{"tcp-capacity/ipv6:ERROR", "udp-capacity/ipv6:ERROR"}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, err := parsedCapacity(t, tt.v6, nil, tt.args...).Plan(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			var events []progress.Event
			ctx := progress.With(t.Context(), func(e progress.Event) { events = append(events, e) })
			checks, _, err := Capacity(ctx, p, "test")
			if err != nil {
				t.Fatal(err)
			}
			if got := statuses(checks); !slices.Equal(got, tt.want) {
				t.Fatalf("%v, want %v", got, tt.want)
			}
			var begins, waits []progress.Event
			for _, e := range events {
				switch e.Kind {
				case progress.Begin:
					begins = append(begins, e)
				case progress.Wait:
					if len(waits) == 0 || waits[len(waits)-1].Check != e.Check || waits[len(waits)-1].Family != e.Family {
						waits = append(waits, e)
					}
				}
			}
			if len(begins) != p.Steps() || len(waits) != tt.waits {
				t.Fatalf("%d steps begun and %d pauses, want %d and %d", len(begins), len(waits), p.Steps(), tt.waits)
			}
			for _, w := range waits {
				if w.Duration != 30*time.Millisecond || w.Elapsed > w.Duration || w.Check == "" {
					t.Errorf("pause event %+v", w)
				}
			}
		})
	}
}

// An interruption during a pause leaves the checks after it SKIP, saying why.
func TestCapacityInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cfg := parsedCapacity(t, true, func(_ context.Context, id string) {
		if id == capacity.TCPID {
			cancel()
		}
	}, "-node", invite("[2001:db8::10]:7443", "192.0.2.10:7443"))
	cfg.pause = time.Hour
	p, err := cfg.Plan(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	checks, _, err := Capacity(ctx, p, "test")
	if err != nil {
		t.Fatal(err)
	}
	if got := statuses(checks); !slices.Equal(got, []string{"tcp-capacity/ipv4:PASS", "udp-capacity/ipv4:SKIP", "tcp-capacity/ipv6:SKIP", "udp-capacity/ipv6:SKIP"}) {
		t.Fatalf("%v", got)
	}
	for _, c := range checks[1:] {
		if c.Warnings[0].Key != "check.interrupted" {
			t.Errorf("%s/%s: %v", c.ID, c.Path.Family, c.Warnings)
		}
	}
}

func TestCapacityHold(t *testing.T) {
	p, err := parsedCapacity(t, true, nil, "-node", invite("192.0.2.10:7443"), "-hold", "50").Plan(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	checks, families, err := Capacity(t.Context(), p, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 || checks[0].ID != capacity.HoldID || !slices.Equal(families, []string{"ipv4"}) || p.Steps() != 1 {
		t.Fatalf("%v on %v", statuses(checks), families)
	}
	if n := p.Notice(); len(n) != 1 || n[0].Key != "tcp_hold.confirm.notice_until_stopped" || n[0].Params["connections"] != 50 {
		t.Fatalf("hold notice %+v", n)
	}
}

func TestCapacityNotice(t *testing.T) {
	dual := invite("[2001:db8::10]:7443", "192.0.2.10:7443")
	for _, tt := range []struct {
		args              []string
		key               string
		families, minutes int
	}{
		// 4 checks of 20000/200 + 40 s each and 3 pauses of 4 min: 560 + 720 s.
		{[]string{"-node", dual}, "capacity.notice", 2, 22},
		{[]string{"-node", dual, "-only", "tcp-capacity", "-family", "4", "-max", "1000"}, "capacity.notice.tcp-capacity", 1, 1},
	} {
		p, err := parsedCapacity(t, true, nil, tt.args...).Plan(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		n := p.Notice()
		if len(n) != 1 || n[0].Key != tt.key || n[0].Params["families"] != tt.families || n[0].Params["minutes"] != tt.minutes {
			t.Errorf("%v: %+v", tt.args, n)
		}
	}
}
