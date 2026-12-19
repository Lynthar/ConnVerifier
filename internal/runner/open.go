package runner

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/probe/extern"
	"github.com/Lynthar/ConnVerifier/internal/probe/gateway"
	"github.com/Lynthar/ConnVerifier/internal/probe/ndt7"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/webload"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/store"
)

// Each public service with a daily limit counts one test per family in a rolling 24 hours.
const openDailyLimit = 4

type openProbe[C any] func(ctx context.Context, cfg C, family, version string) (result.Check, error)

func bindOpen[C any](cfg C, run, override openProbe[C]) func(context.Context, string, string) (result.Check, error) {
	if override != nil {
		run = override
	}
	return func(ctx context.Context, family, version string) (result.Check, error) {
		return run(ctx, cfg, family, version)
	}
}

type openCheck struct {
	id            string
	methodVersion int
	run           func(context.Context, string, string) (result.Check, error)
	named         bool
	notNamed      string
	serverHost    string         // empty for the public service
	dailySource   string         // source_class counted for the public service, empty for no limit
	maxMB, gbitMB int64          // per family, zero maxMB means uncapped
	notice        result.Message // what the confirmation says of where data goes; none for a server the user gave
	route         bool           // a family without a route out is skipped: the server is on the internet
	skipNode      string         // the server a skipped row names
	families      []string       // a single empty family when the tool chooses the path
	skips         map[string]result.Message
}

func (c openCheck) countsDaily() bool { return c.serverHost == "" && c.dailySource != "" }

func (cfg Config) openServerHosts() (ndtHost, libreHost string, err error) {
	if cfg.ndt.ServerURL != "" {
		target, err := ndt7.TargetFromURL(cfg.ndt.ServerURL)
		if err != nil {
			return "", "", err
		}
		ndtHost = target.Hostname
	}
	if cfg.libre.ServerURL != "" {
		base, err := webload.LibreSpeedBaseURL(cfg.libre.ServerURL)
		if err != nil {
			return "", "", err
		}
		libreHost = base.Hostname()
	}
	return ndtHost, libreHost, nil
}

// planOpen records why an open check skips a family: selection, route, custom
// server addresses or a public service's non-interactive limit, in that order.
func (p *Plan) planOpen(ctx context.Context) error {
	cfg := p.cfg
	ndtHost, libreHost, err := cfg.openServerHosts()
	if err != nil {
		return err
	}
	most, gbit := cfg.ndt.Traffic()
	webGbitMB := webload.Traffic()
	notice := func(host string, m result.Message) result.Message {
		if host != "" {
			return result.Message{}
		}
		return m
	}
	p.open = []openCheck{
		{
			id: ndt7.ID, methodVersion: ndt7.MethodVersion,
			run:   bindOpen(cfg.ndt, ndt7.Run, cfg.runNDT7),
			named: cfg.Selected(ndt7.ID), notNamed: "check.mlab_not_named",
			serverHost: ndtHost, dailySource: "mlab", maxMB: most, gbitMB: gbit, route: true,
			notice: notice(ndtHost, result.Message{Key: "mlab.notice", Params: map[string]any{"mb": most, "gbit_mb": gbit}}),
		},
		{
			id: webload.CloudflareID, methodVersion: webload.MethodVersion,
			run:   bindOpen(cfg.cf, webload.RunCloudflare, cfg.runCloudflare),
			named: cfg.Selected(webload.CloudflareID), notNamed: "check.cloudflare_not_named",
			gbitMB: webGbitMB, route: true, notice: result.Message{Key: "cloudflare.notice"},
		},
		{
			id: webload.LibreSpeedID, methodVersion: webload.MethodVersion,
			run:   bindOpen(cfg.libre, webload.RunLibreSpeed, cfg.runLibreSpeed),
			named: cfg.Selected(webload.LibreSpeedID), notNamed: "check.librespeed_not_named",
			serverHost: libreHost, dailySource: "librespeed_public",
			gbitMB: webGbitMB, route: true, notice: notice(libreHost, result.Message{Key: "librespeed.notice"}),
		},
		{
			id: extern.OoklaID, methodVersion: extern.MethodVersion, families: []string{""},
			run:   func(ctx context.Context, _, _ string) (result.Check, error) { return extern.RunOokla(ctx) },
			named: cfg.Selected(extern.OoklaID), notNamed: "check.ookla_not_named",
			gbitMB: 2000, notice: result.Message{Key: "ookla.notice"},
		},
		{
			id: extern.Iperf3ID, methodVersion: extern.MethodVersion, serverHost: cfg.iperf3.Host(), skipNode: cfg.iperf3.String(),
			run: func(ctx context.Context, family, _ string) (result.Check, error) {
				return extern.RunIperf3(ctx, cfg.iperf3, family)
			},
			named: cfg.Selected(extern.Iperf3ID), notNamed: "check.iperf3_not_named",
			gbitMB: 125 * 20, notice: result.Message{Key: "iperf3.notice"},
		},
	}
	only := len(cfg.ids()) > 0
	offerMLab := !only && p.interactive && errors.Is(p.noInvite, nodeclient.ErrNoInvite)
	var active []*openCheck
	for i := range p.open {
		c := &p.open[i]
		if c.families == nil {
			c.families = p.families
		}
		c.skips = make(map[string]result.Message)
		if c.named || (c.id == ndt7.ID && offerMLab) {
			active = append(active, c)
			continue
		}
		key := c.notNamed
		if only {
			key = "check.not_selected"
		}
		for _, f := range c.families {
			c.skips[f] = result.Message{Key: key}
		}
	}
	if len(active) == 0 {
		return nil
	}
	outbound := cfg.outbound
	if outbound == nil {
		outbound = netenv.Outbound
	}
	for _, f := range p.families {
		if _, err := outbound(ctx, f); !errors.Is(err, netenv.ErrNoRoute) {
			continue
		}
		for _, c := range active {
			if c.route {
				c.skips[f] = result.Message{Key: "check.open_no_family", Params: map[string]any{"family": f}}
			}
		}
	}
	for _, c := range active {
		if c.serverHost != "" {
			c.skipMissingFamilies(ctx, cfg.lookup)
		}
	}
	if !p.NeedsSave() {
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
	for _, c := range active {
		if c.countsDaily() {
			c.applyDailyLimit(runs)
		}
	}
	return nil
}

// applyDailyLimit skips the families left to run once the earlier tests in runs and
// this run's preceding families reach openDailyLimit.
func (c openCheck) applyDailyLimit(runs []result.Run) {
	used := 0
	for _, run := range runs {
		for _, saved := range run.Checks {
			if saved.ID == c.id && saved.Status != result.Skip && saved.Params["source_class"] == c.dailySource {
				used++
			}
		}
	}
	for _, f := range c.families {
		if _, skipped := c.skips[f]; skipped {
			continue
		}
		if used >= openDailyLimit {
			c.skips[f] = result.Message{Key: "check.open_daily", Params: map[string]any{"limit": openDailyLimit}}
		}
		used++
	}
}

func savedResultsSince(since time.Time) ([]result.Run, error) {
	dir, err := store.Dir()
	if err != nil {
		return nil, err
	}
	return store.Since(dir, since)
}

// skipMissingFamilies skips a family only when the custom server's addresses are
// known. A DNS failure is left to the measurement so it can report the error.
func (c openCheck) skipMissingFamilies(ctx context.Context, lookup nodeclient.Lookup) {
	var ips []netip.Addr
	if addr, err := netip.ParseAddr(c.serverHost); err == nil {
		ips = []netip.Addr{addr}
	} else {
		ips, err = lookup(ctx, "ip", c.serverHost)
		if err != nil {
			return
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
	for _, f := range c.families {
		if _, skipped := c.skips[f]; !skipped && !has[f] {
			c.skips[f] = result.Message{Key: "check.server_without_family", Params: map[string]any{"family": f}}
		}
	}
}

func (c openCheck) runs() int { return len(c.families) - len(c.skips) }

// NeedsSave reports whether a non-interactive run will use a public service
// whose daily limit is counted from saved results.
func (p Plan) NeedsSave() bool {
	if p.interactive {
		return false
	}
	for _, c := range p.open {
		if c.countsDaily() && c.runs() > 0 {
			return true
		}
	}
	return false
}

// OffersMLab reports whether the default check needs a separate M-Lab answer.
func (p Plan) OffersMLab() bool {
	ndt := p.open[0] // the table's first row
	return !ndt.named && ndt.runs() > 0
}

// DeclineMLab skips the offered checks while preserving reasons for unavailable families.
// Call it only when OffersMLab is true.
func (p *Plan) DeclineMLab() {
	ndt := &p.open[0]
	for _, f := range p.families {
		if _, skipped := ndt.skips[f]; !skipped {
			ndt.skips[f] = result.Message{Key: "check.mlab_declined"}
		}
	}
}

// appendOpen runs each open or external check on its planned families after the preceding
// load has drained, one step per call, and reports the others as SKIP.
func (p Plan) appendOpen(ctx context.Context, checks []result.Check, version string, loaded bool, steps *runSteps) ([]result.Check, error) {
	for _, c := range p.open {
		for _, f := range c.families {
			if why, ok := c.skips[f]; ok {
				path := result.Path{Node: c.skipNode, Family: f, Protocol: "tcp"}
				checks = append(checks, skipped(c.id, c.methodVersion, path, why.Key, why.Params))
				continue
			}
			if loaded {
				pause(ctx, p.settle)
			}
			steps.begin(ctx, f, c.id)
			check, err := c.run(ctx, f, version)
			if err != nil {
				return nil, err
			}
			if i := slices.IndexFunc(checks, func(g result.Check) bool { return g.ID == gateway.ID && g.Path.Family == f }); i >= 0 {
				gateway.NoteLocalAnswer(&check, checks[i])
			}
			endChecks(ctx, check)
			checks = append(checks, check)
			loaded = true
		}
	}
	return checks, nil
}
