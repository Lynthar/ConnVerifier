package runner

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/probe/ndt7"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/store"
)

// mlabDailyLimit is how many M-Lab tests a run without a terminal may start in
// 24 hours, each family one: M-Lab's limit for automated clients.
const mlabDailyLimit = 4

// planNDT7 gives each family ndt7 will not run on its reason: not named and not
// offered, no route out, a custom server without the family, or (without a
// terminal) M-Lab's daily limit reached.
func (p *Plan) planNDT7(ctx context.Context, interactive bool) error {
	cfg := p.cfg
	p.ndt7Skips = make(map[string]result.Message)
	if !cfg.Selected(ndt7.ID) {
		key := ""
		switch {
		case len(cfg.ids()) > 0:
			key = "check.not_selected"
		case !interactive || !errors.Is(p.noInvite, nodeclient.ErrNoInvite):
			key = "check.mlab_not_named"
		}
		if key != "" {
			for _, family := range p.families {
				p.ndt7Skips[family] = result.Message{Key: key}
			}
			return nil
		}
	}
	outbound := cfg.outbound
	if outbound == nil {
		outbound = netenv.Outbound
	}
	var routed []string
	for _, f := range p.families {
		if _, err := outbound(ctx, f); errors.Is(err, netenv.ErrNoRoute) {
			p.ndt7Skips[f] = result.Message{Key: "check.open_no_family", Params: map[string]any{"family": f}}
		} else {
			routed = append(routed, f)
		}
	}
	if len(routed) == 0 {
		return nil
	}
	if cfg.ndt.ServerURL != "" {
		return p.planNDT7Server(ctx, routed)
	}
	if interactive {
		return nil
	}
	read := cfg.savedSince
	if read == nil {
		read = savedResultsSince
	}
	runs, err := read(time.Now().Add(-24 * time.Hour))
	if err != nil {
		return err
	}
	used := 0
	for _, run := range runs {
		for _, c := range run.Checks {
			if c.ID == ndt7.ID && c.Status != result.Skip && c.Params["source_class"] == "mlab" {
				used++
			}
		}
	}
	for i, f := range routed {
		if used+i >= mlabDailyLimit {
			p.ndt7Skips[f] = result.Message{Key: "check.open_daily", Params: map[string]any{"limit": mlabDailyLimit}}
		}
	}
	return nil
}

func savedResultsSince(since time.Time) ([]result.Run, error) {
	dir, err := store.Dir()
	if err != nil {
		return nil, err
	}
	return store.Since(dir, since)
}

// planNDT7Server skips a family only when the custom server's addresses are
// known. A DNS failure is left to the measurement so it can report the error.
func (p *Plan) planNDT7Server(ctx context.Context, routed []string) error {
	t, err := ndt7.TargetFromURL(p.cfg.ndt.ServerURL)
	if err != nil {
		return err
	}
	var ips []netip.Addr
	if addr, err := netip.ParseAddr(t.Hostname); err == nil {
		ips = []netip.Addr{addr}
	} else {
		ips, err = p.cfg.lookup(ctx, "ip", t.Hostname)
		if err != nil {
			return nil
		}
	}
	has := map[string]bool{}
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			has["ipv4"] = true
		} else if ip.Is6() {
			has["ipv6"] = true
		}
	}
	for _, f := range routed {
		if !has[f] {
			p.ndt7Skips[f] = result.Message{Key: "check.server_without_family", Params: map[string]any{"family": f}}
		}
	}
	return nil
}

func (p Plan) ndt7Runs() int { return len(p.families) - len(p.ndt7Skips) }

// RunsMLab reports whether at least one planned check will contact M-Lab.
func (p Plan) RunsMLab() bool { return p.cfg.ndt.ServerURL == "" && p.ndt7Runs() > 0 }

// OffersMLab reports whether the default check needs a separate M-Lab answer.
func (p Plan) OffersMLab() bool { return p.RunsMLab() && !p.cfg.Selected(ndt7.ID) }

// DeclineMLab skips the offered checks while preserving reasons for unavailable families.
// Call it only when OffersMLab is true.
func (p *Plan) DeclineMLab() {
	for _, f := range p.families {
		if _, skipped := p.ndt7Skips[f]; !skipped {
			p.ndt7Skips[f] = result.Message{Key: "check.mlab_declined"}
		}
	}
}

// appendNDT7 runs ndt7 on each family it was planned on, after loaded's load
// and each other drained, and reports the others as SKIP.
func (p Plan) appendNDT7(ctx context.Context, checks []result.Check, version string, loaded bool) ([]result.Check, error) {
	run := p.cfg.runNDT7
	if run == nil {
		run = ndt7.Run
	}
	for _, f := range p.families {
		if why, ok := p.ndt7Skips[f]; ok {
			path := result.Path{Family: f, Protocol: "tcp"}
			checks = append(checks, skipped(ndt7.ID, ndt7.MethodVersion, path, why.Key, why.Params))
			continue
		}
		if loaded {
			pause(ctx, p.settle)
		}
		c, err := run(ctx, p.cfg.ndt, f, version)
		if err != nil {
			return nil, err
		}
		checks = append(checks, c)
		loaded = true
	}
	return checks, nil
}
