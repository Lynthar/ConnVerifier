package runner

import (
	"cmp"
	"context"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/memnet"
	"github.com/Lynthar/ConnVerifier/internal/node"
	"github.com/Lynthar/ConnVerifier/internal/probe/idle"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/stability"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/store"
)

func parsedStability(t *testing.T, v6 bool, args ...string) StabilityConfig {
	t.Helper()
	network := parsedPorts(t, v6)
	cfg := StabilityConfig{lookup: network.lookup, route: network.route, monitor: passingMonitor}
	fs := flag.NewFlagSet("stability", flag.ContinueOnError)
	cfg.RegisterFlags(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func stabilityNode(t *testing.T, limits node.InviteLimits) (protocol.Invite, nodeclient.DialFunc) {
	t.Helper()
	const v4 = "192.0.2.10:7443"
	dir := filepath.Join(t.TempDir(), "node")
	inv, err := node.CreateInvite(dir, "example", []string{"[2001:db8::10]:7443", v4}, 7443, limits)
	if err != nil {
		t.Fatal(err)
	}
	var cfg node.Config
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfg.RegisterFlags(fs)
	if err := fs.Parse([]string{"-state-dir", dir}); err != nil {
		t.Fatal(err)
	}
	ln := memnet.NewListener()
	sockets := node.Sockets{TCP: ln, STAMP: memnet.NewPacketConn(v4)}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- node.ServeOn(ctx, sockets, cfg, "test-node") }()
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return inv, ln.Dial
}

func passingIdle(_ context.Context, cfg idle.Config, sess *nodeclient.Session, inv protocol.Invite, family string) (tcp, udp result.Check) {
	check := func(id, transport string) result.Check {
		return result.Check{ID: id, Status: result.Pass, MethodVersion: idle.MethodVersion,
			Path: result.Path{Node: sess.Addr, Family: family, Protocol: transport},
			Node: &result.NodeReport{Label: inv.Label, Version: sess.Resp.Node.Version}}
	}
	if cfg.Only != idle.UDPID {
		tcp = check(idle.TCPID, "tcp")
	}
	if cfg.Only != idle.TCPID {
		udp = check(idle.UDPID, "udp")
	}
	return tcp, udp
}

func passingMonitor(_ context.Context, _ stability.Config, sess *nodeclient.Session, inv protocol.Invite, family string) result.Check {
	return result.Check{ID: stability.ID, Status: result.Pass, MethodVersion: stability.MethodVersion,
		Path: result.Path{Node: sess.Addr, Family: family, Protocol: "tcp+udp"},
		Node: &result.NodeReport{Label: inv.Label, Version: sess.Resp.Node.Version}}
}

func TestStabilityValidate(t *testing.T) {
	v4 := invite("192.0.2.10:7443")
	for _, tt := range []struct {
		args  []string
		valid bool
	}{
		{[]string{"-node", v4}, true},
		{[]string{"-node", v4, "-duration=2m", "-only=udp-idle,tcp-idle"}, true},
		{[]string{"-node", v4, "-duration=24h", "-only=tcp-idle"}, true},
		{[]string{"-node", v4, "-duration=1m"}, false},
		{[]string{"-node", v4, "-duration=25h"}, false},
		{[]string{"-node", v4, "-only=tcp-idle,tcp-load"}, false},
		{[]string{"-node", v4, "-family=5"}, false},
		{[]string{"-node", v4, "-dial-timeout=0"}, false},
		{nil, false},
	} {
		if err := parsedStability(t, true, tt.args...).Validate(); (err == nil) != tt.valid {
			t.Errorf("%v: %v, want valid %v", tt.args, err, tt.valid)
		}
	}
	if _, err := parsedStability(t, true, "-node", v4, "-family=6").Plan(t.Context()); err == nil {
		t.Fatal("planned IPv6 with an IPv4-only invite")
	}
}

func TestStabilityFamilies(t *testing.T) {
	v4 := onFamily("ipv4", idle.TCPID, idle.UDPID, stability.ID)
	for _, tt := range []struct {
		name   string
		v6     bool
		args   []string
		want   []string
		reason string
		steps  []wantStep
	}{
		{"idle only", true, []string{"-family=4", "-only=udp-idle,tcp-idle"}, []string{"tcp-idle/ipv4:PASS", "udp-idle/ipv4:PASS", "stability/ipv4:SKIP"}, "check.not_selected", []wantStep{onFamily("ipv4", idle.TCPID, idle.UDPID)}},
		{"timeline only", true, []string{"-family=4", "-only=stability"}, []string{"tcp-idle/ipv4:SKIP", "udp-idle/ipv4:SKIP", "stability/ipv4:PASS"}, "check.not_selected", []wantStep{onFamily("ipv4", stability.ID)}},
		{"timeline with TCP", true, []string{"-family=4", "-only=stability,tcp-idle"}, []string{"tcp-idle/ipv4:PASS", "udp-idle/ipv4:SKIP", "stability/ipv4:PASS"}, "check.not_selected", []wantStep{onFamily("ipv4", idle.TCPID, stability.ID)}},
		{"no IPv6 route", false, nil, []string{"tcp-idle/ipv4:PASS", "udp-idle/ipv4:PASS", "stability/ipv4:PASS", "tcp-idle/ipv6:SKIP", "udp-idle/ipv6:SKIP", "stability/ipv6:SKIP"}, "check.no_family", []wantStep{v4}},
		{"one check on IPv6", true, []string{"-family=6", "-only=udp-idle"}, []string{"tcp-idle/ipv6:SKIP", "udp-idle/ipv6:PASS", "stability/ipv6:SKIP"}, "check.not_selected", []wantStep{onFamily("ipv6", idle.UDPID)}},
		{"no route", false, []string{"-family=6"}, []string{"tcp-idle/ipv6:ERROR", "udp-idle/ipv6:ERROR", "stability/ipv6:ERROR"}, "session.error.node_unreachable", nil},
		{"no address", true, []string{"-node", invite("node.example:7443")}, []string{"tcp-idle/:ERROR", "udp-idle/:ERROR", "stability/:ERROR"}, "session.error.node_unreachable", nil},
		{"session refused", true, []string{"-node", "refused", "-family=4"}, []string{"tcp-idle/ipv4:ERROR", "udp-idle/ipv4:ERROR", "stability/ipv4:ERROR"}, "session.error.session_refused", []wantStep{v4}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inv, dial := stabilityNode(t, node.DefaultInviteLimits)
			cfg := parsedStability(t, tt.v6, tt.args...)
			switch cfg.node {
			case "refused":
				inv.Token[0] ^= 1
				fallthrough
			case "":
				cfg.node = inv.Encode()
			}
			cfg.dial, cfg.run = dial, passingIdle
			if len(tt.steps) > 0 {
				cfg.run = func(ctx context.Context, ic idle.Config, s *nodeclient.Session, inv protocol.Invite, family string) (result.Check, result.Check) {
					ids := slices.DeleteFunc(slices.Clone(tt.steps[0].checks), func(id string) bool { return id == stability.ID })
					if len(ids) == 0 || (len(ids) == 1 && ic.Only != ids[0]) {
						t.Errorf("idle measurement selected %q for %v", ic.Only, ids)
					}
					return passingIdle(ctx, ic, s, inv, family)
				}
				cfg.monitor = func(ctx context.Context, sc stability.Config, s *nodeclient.Session, inv protocol.Invite, family string) result.Check {
					if !slices.Contains(tt.steps[0].checks, stability.ID) {
						t.Error("ran the unselected timeline")
					}
					return passingMonitor(ctx, sc, s, inv, family)
				}
			}
			p, err := cfg.Plan(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var events []progress.Event
			ctx := progress.With(t.Context(), func(e progress.Event) {
				mu.Lock()
				defer mu.Unlock()
				events = append(events, e)
			})
			checks, err := Stability(ctx, p, "test", nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := statuses(checks); !slices.Equal(got, tt.want) || p.Runs() != len(tt.steps) {
				t.Fatalf("%v and %d runs, want %v and %d", got, p.Runs(), tt.want, len(tt.steps))
			}
			for _, c := range checks {
				switch c.Status {
				case result.Skip:
					if len(c.Warnings) != 1 || c.Warnings[0].Key != tt.reason {
						t.Errorf("skip reason: %+v", c.Warnings)
					}
				case result.Error:
					if c.Error == nil || c.Error.Key != tt.reason {
						t.Errorf("session failure: %+v", c.Error)
					}
				}
			}
			// Starts and ends from different families may interleave.
			slices.SortStableFunc(events, func(a, b progress.Event) int { return cmp.Compare(a.Family, b.Family) })
			assertSteps(t, checks, events, tt.steps)
		})
	}
}

func TestStabilityFamiliesOverlap(t *testing.T) {
	inv, dial := stabilityNode(t, node.DefaultInviteLimits)
	cfg := parsedStability(t, true, "-node", inv.Encode())
	cfg.dial = dial
	v4Started, v6Ended := make(chan struct{}), make(chan struct{})
	cfg.run = func(ctx context.Context, ic idle.Config, s *nodeclient.Session, inv protocol.Invite, family string) (result.Check, result.Check) {
		wait := v4Started
		if family == "ipv4" {
			close(v4Started)
			wait = v6Ended
		}
		select {
		case <-wait:
		case <-ctx.Done():
			t.Error("the two families did not run concurrently")
		}
		return passingIdle(ctx, ic, s, inv, family)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ctx = progress.With(ctx, func(e progress.Event) {
		if e.Kind == progress.End && e.Family == "ipv6" && e.Check == idle.UDPID {
			close(v6Ended)
		}
	})
	p, err := cfg.Plan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checks, err := Stability(ctx, p, "test", nil)
	want := []string{"tcp-idle/ipv4:PASS", "udp-idle/ipv4:PASS", "stability/ipv4:PASS", "tcp-idle/ipv6:PASS", "udp-idle/ipv6:PASS", "stability/ipv6:PASS"}
	if got := statuses(checks); err != nil || !slices.Equal(got, want) || ctx.Err() != nil {
		t.Fatalf("IPv6 finished first: %v, %v, context %v", got, err, ctx.Err())
	}
}

func TestStabilityRecording(t *testing.T) {
	inv, dial := stabilityNode(t, node.DefaultInviteLimits)
	for _, save := range []bool{true, false} {
		root := t.TempDir()
		for _, key := range []string{"HOME", "XDG_STATE_HOME", "LocalAppData"} {
			t.Setenv(key, root)
		}
		dir, err := store.Dir()
		if err != nil {
			t.Fatal(err)
		}
		started, id := time.Now(), NewRunID()
		var r *store.Recorder
		if save {
			r, err = store.Begin(dir, started, id)
			if err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		t.Cleanup(cancel)
		var recorded atomic.Int32
		cfg := parsedStability(t, true, "-node", inv.Encode(), "-only=stability")
		cfg.dial = dial
		cfg.monitor = func(ctx context.Context, sc stability.Config, s *nodeclient.Session, inv protocol.Invite, family string) result.Check {
			if save {
				sent := uint64(4)
				if family == "ipv6" {
					sent = 6
				}
				sc.OnWindow(stability.Window{Start: started.UTC(), End: started.Add(time.Second).UTC(), Sent: sent})
				sc.OnEvent(result.Event{At: started.UTC(), Kind: "drop", Params: map[string]any{"bucket": "closed", "count": sent}})
				if recorded.Add(1) == 2 {
					cancel()
				}
				<-ctx.Done()
			} else if sc.OnWindow != nil || sc.OnEvent != nil {
				t.Error("installed recording callbacks with saving disabled")
			}
			return passingMonitor(ctx, sc, s, inv, family)
		}
		p, err := cfg.Plan(ctx)
		if err != nil {
			t.Fatal(err)
		}
		checks, err := Stability(ctx, p, "test", r)
		if err != nil {
			t.Fatal(err)
		}
		run := NewRunWithID(id, started, time.Now(), p.Families(), "test", checks...)
		var name string
		for _, c := range checks {
			value, ok := c.Params["windows"].(string)
			if ok != (save && c.ID == stability.ID) {
				t.Fatalf("save %t: %s %s has params %v", save, c.ID, c.Path.Family, c.Params)
			}
			if ok {
				if value == "" || filepath.Base(value) != value || (name != "" && value != name) {
					t.Fatalf("families referred to %q and %q", name, value)
				}
				name = value
			}
		}
		if !save {
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatalf("results directory with saving disabled: %v", err)
			}
			continue
		}
		replay, err := store.Load(filepath.Join(dir, name))
		if err != nil || len(replay.Checks) != 2 {
			t.Fatalf("recording: %+v, %v", replay, err)
		}
		for i, c := range replay.Checks {
			family, sent := []string{"ipv4", "ipv6"}[i], []uint64{4, 6}[i]
			if c.Path.Family != family || len(c.Events) != 1 || c.Events[0].Params["count"] != float64(sent) || c.ElapsedMs != 1000 {
				t.Fatalf("recorded %s: %+v", family, c)
			}
			found := false
			for _, m := range c.Metrics {
				if m.ID == "loss" && m.Samples == sent {
					found = true
				}
			}
			if !found {
				t.Errorf("%s windows: %+v", family, c.Metrics)
			}
		}
		file, err := store.Save(dir, run)
		if err != nil || file != filepath.Join(dir, strings.TrimSuffix(name, ".d")+".json") || run.RunID != id || !run.Started.Equal(started) {
			t.Fatalf("final result %q, id %q, start %v, error %v", file, run.RunID, run.Started, err)
		}
		if dirs, err := store.Interrupted(dir); err != nil || len(dirs) != 0 {
			t.Fatalf("completed run listed as interrupted: %v, %v", dirs, err)
		}
	}
}

func TestStabilitySessionBudget(t *testing.T) {
	for _, tt := range []struct {
		name     string
		args     []string
		duration time.Duration
		idleCap  int
		wantIdle int
	}{
		{"default", nil, 32 * time.Minute, 3600, 1980},
		{"short grant", []string{"-duration=2m"}, 2 * time.Minute, 60, 60},
		{"grant covers only the reply wait", []string{"-duration=2m"}, 2 * time.Minute, 35, 35},
		{"protocol maximum", []string{"-duration=24h"}, 24 * time.Hour, protocol.MaxIdleTimeoutS, protocol.MaxIdleTimeoutS},
	} {
		t.Run(tt.name, func(t *testing.T) {
			limits := node.DefaultInviteLimits
			limits.MaxIdleTimeoutS, limits.MaxDurationS = tt.idleCap, protocol.MaxDurationS
			inv, dial := stabilityNode(t, limits)
			cfg := parsedStability(t, true, append(tt.args, "-node", inv.Encode(), "-family=4")...)
			cfg.dial = dial
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var measured idle.Config
			started := make(chan *nodeclient.Session, 1)
			cfg.monitor = func(ctx context.Context, sc stability.Config, s *nodeclient.Session, inv protocol.Invite, family string) result.Check {
				started <- s
				return passingMonitor(ctx, sc, s, inv, family)
			}
			cfg.run = func(ctx context.Context, ic idle.Config, s *nodeclient.Session, inv protocol.Invite, family string) (result.Check, result.Check) {
				measured = ic
				select {
				case other := <-started:
					if other != s {
						t.Error("the monitor used a different session")
					}
				case <-time.After(2 * time.Second):
					t.Error("the monitor did not run alongside the idle checks")
				}
				if _, err := s.Idle(ctx); err != nil {
					t.Errorf("session did not serve idle records: %v", err)
				}
				cancel()
				return passingIdle(ctx, ic, s, inv, family)
			}
			p, err := cfg.Plan(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(p.Families(), []string{"ipv4"}) || p.Notice().Key != "stability.notice" || p.Notice().Params["duration_ms"] != tt.duration.Milliseconds() {
				t.Fatalf("plan families %v, notice %+v", p.Families(), p.Notice())
			}
			start := time.Now()
			checks, err := Stability(ctx, p, "test", nil)
			if err != nil || len(checks) != 3 {
				t.Fatalf("session: %v, %v", checks, err)
			}
			if measured.Until.Before(start.Add(tt.duration)) || measured.Until.After(time.Now().Add(tt.duration)) || measured.DialTimeout != 5*time.Second {
				t.Errorf("idle settings: %+v", measured)
			}
			if tt.wantIdle == 35 {
				if measured.MaxIdle == 0 || measured.MaxIdle >= idle.Rungs[0] {
					t.Errorf("a 35-second grant allowed a rung: MaxIdle %v", measured.MaxIdle)
				}
			} else if measured.MaxIdle != time.Duration(tt.wantIdle-35)*time.Second {
				t.Errorf("granted %ds idle, got MaxIdle %v", tt.wantIdle, measured.MaxIdle)
			}
			want := result.Grant{Connections: 32, DialRate: 64, DurationS: int(tt.duration.Seconds()) + 120, IdleTimeoutS: tt.wantIdle, StampRate: 10}
			for _, c := range checks {
				n := c.Node
				if n == nil || n.Version != "test-node" || n.ObservedAddr == "" || n.Granted == nil || *n.Granted != want ||
					n.LoadStart == nil || n.LoadEnd == nil || n.LoadEnd.Sessions != 0 {
					t.Errorf("node report after cancellation: %+v", n)
				}
			}
		})
	}
}
