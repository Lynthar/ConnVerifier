package runner

import (
	"context"
	"errors"
	"flag"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/idle"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/stability"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/store"
)

var stabilityIDs = []string{idle.TCPID, idle.UDPID, stability.ID}

// StabilityCheckNames lists the check IDs accepted by stability -only.
func StabilityCheckNames() string { return strings.Join(stabilityIDs, ", ") }

// StabilityConfig selects the node, checks, address families and run duration.
type StabilityConfig struct {
	only, family, node    string
	duration, dialTimeout time.Duration

	// Tests replace the resolver, route, control connection and measurement.
	lookup  nodeclient.Lookup
	route   routeFunc
	dial    nodeclient.DialFunc
	run     func(context.Context, idle.Config, *nodeclient.Session, protocol.Invite, string) (result.Check, result.Check)
	monitor func(context.Context, stability.Config, *nodeclient.Session, protocol.Invite, string) result.Check
}

// RegisterFlags binds the stability command's settings to fs.
func (cfg *StabilityConfig) RegisterFlags(fs *flag.FlagSet) {
	fs.StringVar(&cfg.only, "only", "", "")
	fs.StringVar(&cfg.family, "family", "", "")
	fs.StringVar(&cfg.node, "node", "", "")
	fs.DurationVar(&cfg.duration, "duration", 32*time.Minute, "") // the 30-minute rung and its reply wait fit
	fs.DurationVar(&cfg.dialTimeout, "dial-timeout", 5*time.Second, "")
}

// validateFlags returns the selected checks in result order.
func (cfg StabilityConfig) validateFlags() ([]string, error) {
	selected := make(map[string]bool)
	for name := range strings.SplitSeq(cfg.only, ",") {
		id := strings.TrimSpace(name)
		if id == "" {
			continue
		}
		if !slices.Contains(stabilityIDs, id) {
			return nil, i18n.Errorf("config.runner.only", map[string]any{"value": strconv.Quote(id), "checks": StabilityCheckNames()})
		}
		selected[id] = true
	}
	if cfg.family != "" && cfg.family != "4" && cfg.family != "6" {
		return nil, i18n.Errorf("config.runner.family", map[string]any{"value": strconv.Quote(cfg.family)})
	}
	if cfg.duration < 2*time.Minute || cfg.duration > 24*time.Hour {
		return nil, i18n.Errorf("config.stability.duration", nil)
	}
	if cfg.dialTimeout <= 0 {
		return nil, i18n.Errorf("config.ports.dial_timeout", nil)
	}
	var ids []string
	for _, id := range stabilityIDs {
		if len(selected) == 0 || selected[id] {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// Validate checks the settings and requires a node invite.
func (cfg StabilityConfig) Validate() error {
	if _, err := cfg.validateFlags(); err != nil {
		return err
	}
	_, err := nodeclient.ResolveInvite(cfg.node)
	return err
}

// StabilityPlan holds the selected checks and the node addresses for each family.
type StabilityPlan struct {
	cfg      StabilityConfig
	families []string
	ids      []string
	groups   []group
}

// Plan resolves the invite and determines which address families can run.
func (cfg StabilityConfig) Plan(ctx context.Context) (StabilityPlan, error) {
	ids, err := cfg.validateFlags()
	if err != nil {
		return StabilityPlan{}, err
	}
	inv, err := nodeclient.ResolveInvite(cfg.node)
	if err != nil {
		return StabilityPlan{}, err
	}
	p := StabilityPlan{cfg: cfg, ids: ids, families: families}
	if cfg.family != "" {
		p.families = []string{"ipv" + cfg.family}
	}
	lookup, route := cfg.lookup, cfg.route
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	if route == nil {
		route = netenv.RouteTo
	}
	p.groups, err = groupsFor(ctx, inv, p.families, cfg.family, lookup, route)
	if err != nil {
		p.groups = []group{{inv: inv, err: err}}
	}
	if missingFamily(p.groups) {
		return StabilityPlan{}, i18n.Errorf("config.runner.missing_family", map[string]any{"family": cfg.family})
	}
	return p, nil
}

// Families are the address families selected for the run.
func (p StabilityPlan) Families() []string { return p.families }

// Duration is how long the selected families run concurrently.
func (p StabilityPlan) Duration() time.Duration { return p.cfg.duration }

// Runs counts the families that open a session, one progress step each.
func (p StabilityPlan) Runs() int {
	n := 0
	for _, g := range p.groups {
		if g.runs() {
			n++
		}
	}
	return n
}

// Notice describes the time and traffic budget before the checks start.
func (p StabilityPlan) Notice() result.Message {
	key := "stability.notice"
	if !slices.Contains(p.ids, stability.ID) {
		key = "stability.notice.idle"
	}
	return result.Message{Key: key, Params: map[string]any{"duration_ms": p.cfg.duration.Milliseconds()}}
}

// Stability measures all reachable families concurrently and returns their checks
// in family order, with each timeline after the two idle checks. It closes the
// recorder before returning and preserves the checks if only recording failed.
func Stability(ctx context.Context, p StabilityPlan, version string, recorder *store.Recorder) ([]result.Check, error) {
	rows := make([][]result.Check, len(p.groups))
	errs := make([]error, len(p.groups))
	steps := runSteps{total: p.Runs()}
	var workers sync.WaitGroup
	for i, g := range p.groups {
		if g.runs() {
			steps.begin(ctx, g.family, p.ids...)
		}
		workers.Go(func() {
			rows[i], errs[i] = p.runFamily(ctx, g, version, recorder)
		})
	}
	workers.Wait()
	var recordErr error
	if recorder != nil {
		recordErr = recorder.Close()
	}
	if err := errors.Join(errs...); err != nil {
		return nil, errors.Join(err, recordErr)
	}
	checks := slices.Concat(rows...)
	if recorder != nil {
		for i := range checks {
			c := &checks[i]
			if c.ID == stability.ID && c.Status != result.Skip && c.Status != result.Error {
				recorder.Annotate(c)
			}
		}
	}
	return checks, recordErr
}

func (p StabilityPlan) runFamily(ctx context.Context, g group, version string, recorder *store.Recorder) ([]result.Check, error) {
	checks := make([]result.Check, len(stabilityIDs))
	var failure *nodeclient.Error
	start := time.Now()
	if g.runs() {
		err := p.measure(ctx, g, version, start, checks, recorder)
		if err != nil && !errors.As(err, &failure) {
			return nil, err
		}
	} else if g.err != nil {
		failure = &nodeclient.Error{Kind: nodeclient.KindUnreachable, Err: g.err}
	}
	for i, id := range stabilityIDs {
		transport, _, _ := strings.Cut(id, "-")
		method := idle.MethodVersion
		if id == stability.ID {
			transport, method = "tcp+udp", stability.MethodVersion
		}
		path := result.Path{Node: g.inv.Addrs[0], Family: g.family, Protocol: transport}
		switch {
		case !slices.Contains(p.ids, id):
			checks[i] = skipped(id, method, path, "check.not_selected", nil)
		case g.skip != "":
			checks[i] = skipped(id, method, path, g.skip, map[string]any{"family": g.family})
		case failure != nil:
			checks[i] = result.Check{ID: id, MethodVersion: method, Path: path,
				Params: map[string]any{}, Metrics: []result.Metric{}, ElapsedMs: time.Since(start).Milliseconds()}
			nodeclient.Failed(&checks[i], failure)
		}
		if g.runs() && checks[i].Status != result.Skip {
			endChecks(ctx, checks[i])
		}
	}
	return checks, nil
}

func (p StabilityPlan) measure(ctx context.Context, g group, version string, start time.Time, checks []result.Check, recorder *store.Recorder) error {
	cfg := p.cfg
	dial := cfg.dial
	if dial == nil {
		dial = netx.Dialer(cfg.dialTimeout, 0).DialContext
	}
	seconds := int(math.Ceil(cfg.duration.Seconds()))
	want := protocol.Limits{Connections: 32, DialRate: 64, DurationS: seconds + 120,
		IdleTimeoutS: min(seconds+60, protocol.MaxIdleTimeoutS), StampRate: 10}
	sess, err := nodeclient.Open(ctx, g.inv, dial, cfg.dialTimeout, version, protocol.SessionRequest{Check: protocol.CheckStability, Want: want})
	if err != nil {
		return err
	}
	grant := sess.Resp.Granted
	// Zero means uncapped to Measure. A grant of 35 s or less fits no rung.
	maxIdle := max(time.Nanosecond, time.Duration(grant.IdleTimeoutS)*time.Second-35*time.Second)
	until := start.Add(cfg.duration)
	tcp, udp := slices.Contains(p.ids, idle.TCPID), slices.Contains(p.ids, idle.UDPID)
	var workers sync.WaitGroup
	if tcp || udp {
		ic := idle.Config{Until: until, MaxIdle: maxIdle, DialTimeout: cfg.dialTimeout}
		if !tcp {
			ic.Only = idle.UDPID
		} else if !udp {
			ic.Only = idle.TCPID
		}
		run := cfg.run
		if run == nil {
			run = idle.Measure
		}
		workers.Go(func() { checks[0], checks[1] = run(ctx, ic, sess, g.inv, g.family) })
	}
	if slices.Contains(p.ids, stability.ID) {
		monitor := cfg.monitor
		if monitor == nil {
			monitor = stability.Monitor
		}
		sc := stability.Config{Until: until, DialTimeout: cfg.dialTimeout}
		if recorder != nil {
			sc.OnWindow = func(w stability.Window) { recorder.Window(g.family, w) }
			sc.OnEvent = func(e result.Event) { recorder.Event(g.family, e) }
		}
		workers.Go(func() { checks[2] = monitor(ctx, sc, sess, g.inv, g.family) })
	}
	workers.Wait()
	end := sess.End()
	for i := range checks {
		c := &checks[i]
		if c.ID == "" {
			continue
		}
		c.Node.ObservedAddr = sess.Resp.ObservedAddr
		c.Node.Granted = &result.Grant{Connections: grant.Connections, DialRate: grant.DialRate,
			DurationS: grant.DurationS, IdleTimeoutS: grant.IdleTimeoutS, StampRate: grant.StampRate}
		c.Node.LoadStart = nodeclient.Load(&sess.Resp.Node)
		c.Node.LoadEnd = nodeclient.EndLoad(end)
	}
	return nil
}
