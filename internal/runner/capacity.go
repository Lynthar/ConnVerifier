package runner

import (
	"context"
	"flag"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/probe/capacity"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// capacityIDs are the capacity command's checks in the order they run on a family.
var capacityIDs = []string{capacity.TCPID, capacity.UDPID}

// CapacityCheckNames lists the comma-separated names accepted by capacity -only.
func CapacityCheckNames() string { return strings.Join(capacityIDs, ", ") }

// capacityPause comes before every check but the first: a carrier NAT keeps a
// reset TCP connection's state four minutes (RFC 7857 §2.2), and a table still
// holding the last check's entries reads low.
const capacityPause = 4 * time.Minute

const (
	defaultCapacityMax  = 20000
	defaultCapacityRate = 200
	maxCapacity         = 1_000_000
	maxCapacityRate     = 100_000
)

// CapacityConfig selects what the capacity command runs: by default how many TCP
// connections and UDP mappings each family's path holds; with -hold, a fixed
// number of TCP connections held for a while (tcp-hold). Both are stress checks.
type CapacityConfig struct {
	only, family, node string
	max, rate, hold    int
	dialTimeout        time.Duration
	localAddrs         string
	holdCfg            capacity.Config
	// Tests replace these; nil or zero means the network, the checks and capacityPause.
	lookup  nodeclient.Lookup
	route   routeFunc
	runTCP  func(context.Context, capacity.RampConfig, protocol.Invite, string) (result.Check, error)
	runUDP  func(context.Context, capacity.RampConfig, protocol.Invite, string) (result.Check, error)
	runHold func(context.Context, capacity.Config, string) (result.Check, error)
	pause   time.Duration
}

func (cfg *CapacityConfig) RegisterFlags(fs *flag.FlagSet) {
	fs.StringVar(&cfg.only, "only", "", "")
	fs.StringVar(&cfg.family, "family", "", "")
	fs.StringVar(&cfg.node, "node", "", "")
	fs.IntVar(&cfg.max, "max", defaultCapacityMax, "")
	fs.IntVar(&cfg.rate, "rate", defaultCapacityRate, "")
	fs.IntVar(&cfg.hold, "hold", 0, "")
	fs.DurationVar(&cfg.dialTimeout, "dial-timeout", 5*time.Second, "")
	fs.StringVar(&cfg.localAddrs, "local-addr", "", "")
	cfg.holdCfg.RegisterFlags(fs)
}

func (cfg CapacityConfig) ids() []string {
	if cfg.only == "" {
		return capacityIDs
	}
	var ids []string
	for _, id := range capacityIDs {
		for want := range strings.SplitSeq(cfg.only, ",") {
			if strings.TrimSpace(want) == id {
				ids = append(ids, id)
				break
			}
		}
	}
	return ids
}

// sources parses -local-addr; Validate has checked each is an address of this host.
func (cfg CapacityConfig) sources() []netip.Addr {
	var addrs []netip.Addr
	for s := range strings.SplitSeq(cfg.localAddrs, ",") {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			addrs = append(addrs, a.Unmap())
		}
	}
	return addrs
}

func (cfg CapacityConfig) holdConfig() capacity.Config {
	hc := cfg.holdCfg
	hc.Use(cfg.node, cfg.hold, cfg.rate, cfg.dialTimeout)
	return hc
}

// Validate reports the first setting that is out of range or does not go with
// -hold, or why no invite was found.
func (cfg CapacityConfig) Validate() error {
	switch {
	case cfg.hold < 0:
		return i18n.Errorf("config.capacity.clients", map[string]any{"max": maxCapacity})
	case cfg.hold > 0 && (cfg.only != "" || cfg.family != "" || cfg.max != defaultCapacityMax || cfg.localAddrs != ""):
		return i18n.Errorf("config.capacity.ramp_flags", nil)
	case cfg.hold > 0:
		return cfg.holdConfig().Validate()
	case cfg.holdCfg.HoldFlagsSet():
		return i18n.Errorf("config.capacity.hold_flags", nil)
	}
	for want := range strings.SplitSeq(cfg.only, ",") {
		if want = strings.TrimSpace(want); want != "" && !slices.Contains(capacityIDs, want) {
			return i18n.Errorf("config.runner.only", map[string]any{"value": strconv.Quote(want), "checks": CapacityCheckNames()})
		}
	}
	switch {
	case cfg.family != "" && cfg.family != "4" && cfg.family != "6":
		return i18n.Errorf("config.runner.family", map[string]any{"value": strconv.Quote(cfg.family)})
	case cfg.max <= 0 || cfg.max > maxCapacity:
		return i18n.Errorf("config.capacity.max", map[string]any{"max": maxCapacity})
	case cfg.rate <= 0 || cfg.rate > maxCapacityRate:
		return i18n.Errorf("config.capacity.start_rate", map[string]any{"max": maxCapacityRate})
	case cfg.dialTimeout <= 0:
		return i18n.Errorf("config.capacity.dial_timeout", nil)
	}
	if cfg.localAddrs != "" {
		own, err := net.InterfaceAddrs()
		if err != nil {
			return i18n.Errorf("config.capacity.local_addr", map[string]any{"value": strconv.Quote(cfg.localAddrs)})
		}
		for s := range strings.SplitSeq(cfg.localAddrs, ",") {
			a, err := netip.ParseAddr(strings.TrimSpace(s))
			if err != nil || !slices.ContainsFunc(own, func(o net.Addr) bool {
				p, ok := o.(*net.IPNet)
				return ok && p.IP.Equal(a.AsSlice())
			}) {
				return i18n.Errorf("config.capacity.local_addr", map[string]any{"value": strconv.Quote(strings.TrimSpace(s))})
			}
		}
	}
	_, err := nodeclient.ResolveInvite(cfg.node)
	return err
}

// CapacityPlan is what Capacity runs, settled before the confirmation.
type CapacityPlan struct {
	cfg       CapacityConfig
	families  []string
	inv       protocol.Invite
	lookupErr error
	groups    []group
}

// Plan resolves the invite into its families as Config.Plan does; the
// fixed-count check takes the invite as it is. It fails when -family names a
// family the invite has no address of.
func (cfg CapacityConfig) Plan(ctx context.Context) (CapacityPlan, error) {
	p := CapacityPlan{cfg: cfg, families: families}
	var err error
	if p.inv, err = nodeclient.ResolveInvite(cfg.node); err != nil {
		return CapacityPlan{}, err
	}
	if cfg.hold > 0 {
		p.families = nil
		return p, nil
	}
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
	if p.groups, p.lookupErr = groupsFor(ctx, p.inv, p.families, cfg.family, lookup, route); p.lookupErr != nil {
		return p, nil
	}
	if missingFamily(p.groups) {
		return CapacityPlan{}, i18n.Errorf("config.runner.missing_family", map[string]any{"family": cfg.family})
	}
	return p, nil
}

// Steps counts the checks that run, each a progress step.
func (p CapacityPlan) Steps() int {
	if p.cfg.hold > 0 {
		return 1
	}
	n := 0
	for _, g := range p.groups {
		if g.runs() {
			n += len(p.cfg.ids())
		}
	}
	return n
}

// Notice says what the run does to the network, for the confirmation.
func (p CapacityPlan) Notice() []result.Message {
	if p.cfg.hold > 0 {
		return []result.Message{p.cfg.holdConfig().Notice()}
	}
	ids := p.cfg.ids()
	key := "capacity.notice"
	if len(ids) == 1 {
		key = "capacity.notice." + ids[0]
	}
	steps := p.Steps()
	perCheck := float64(p.cfg.max)/float64(p.cfg.rate) + 40 // the ramp, confirmation and probe
	seconds := float64(steps)*perCheck + float64(max(steps-1, 0))*capacityPause.Seconds()
	return []result.Message{{Key: key, Params: map[string]any{
		"node": p.inv.Label, "max": p.cfg.max, "rate": p.cfg.rate,
		"families": max(steps/len(ids), 1), "minutes": int(math.Ceil(seconds / 60)),
	}}}
}

// Capacity runs p: the fixed-count check alone, or on each family in turn TCP
// connections then UDP mappings, a pause before every check but the first.
// Checks not selected, that cannot run there or that an interruption kept from
// running are SKIP. It returns the families measured, and an error only when a
// configuration is invalid.
func Capacity(ctx context.Context, p CapacityPlan, version string) ([]result.Check, []string, error) {
	cfg := p.cfg
	if cfg.hold > 0 {
		run := cfg.runHold
		if run == nil {
			run = capacity.Run
		}
		steps := runSteps{total: 1}
		steps.begin(ctx, "", capacity.HoldID)
		c, err := run(ctx, cfg.holdConfig(), version)
		if err != nil {
			return nil, nil, err
		}
		endChecks(ctx, c)
		var fams []string // empty when the invite names its node by host name
		if c.Path.Family != "" {
			fams = []string{c.Path.Family}
		}
		return []result.Check{c}, fams, nil
	}

	runs := map[string]func(context.Context, capacity.RampConfig, protocol.Invite, string) (result.Check, error){
		capacity.TCPID: cfg.runTCP, capacity.UDPID: cfg.runUDP,
	}
	if runs[capacity.TCPID] == nil {
		runs[capacity.TCPID] = capacity.RunTCP
	}
	if runs[capacity.UDPID] == nil {
		runs[capacity.UDPID] = capacity.RunUDP
	}
	versions := map[string]int{capacity.TCPID: capacity.TCPMethodVersion, capacity.UDPID: capacity.UDPMethodVersion}
	protos := map[string]string{capacity.TCPID: "tcp", capacity.UDPID: "udp"}
	rc := capacity.DefaultRamp()
	rc.Max, rc.Rate, rc.DialTimeout, rc.LocalAddrs = cfg.max, cfg.rate, cfg.dialTimeout, cfg.sources()
	pause := cfg.pause
	if pause == 0 {
		pause = capacityPause
	}
	ids := cfg.ids()
	skip := func(id, node, family, why string, params map[string]any) result.Check {
		return skipped(id, versions[id], result.Path{Node: node, Family: family, Protocol: protos[id]}, why, params)
	}
	if p.lookupErr != nil {
		var checks []result.Check
		for _, id := range capacityIDs {
			c := skip(id, p.inv.Addrs[0], "", "", nil)
			c.Warnings = nil
			nodeclient.Failed(&c, &nodeclient.Error{Kind: nodeclient.KindUnreachable, Err: p.lookupErr})
			checks = append(checks, c)
		}
		return checks, p.families, nil
	}

	var checks []result.Check
	steps := runSteps{total: p.Steps()}
	ran := false
	for _, g := range p.groups {
		node := ""
		if len(g.inv.Addrs) > 0 {
			node = g.inv.Addrs[0]
		}
		for _, id := range capacityIDs {
			switch {
			case !slices.Contains(ids, id):
				checks = append(checks, skip(id, node, g.family, "check.not_selected", nil))
				continue
			case g.skip != "":
				checks = append(checks, skip(id, node, g.family, g.skip, map[string]any{"family": g.family}))
				continue
			case g.err != nil:
				c := skip(id, node, g.family, "", nil)
				c.Warnings = nil
				nodeclient.Failed(&c, &nodeclient.Error{Kind: nodeclient.KindUnreachable, Err: g.err})
				checks = append(checks, c)
				continue
			case ctx.Err() != nil:
				checks = append(checks, skip(id, node, g.family, "check.interrupted", nil))
				continue
			}
			steps.begin(ctx, g.family, id)
			if ran && !wait(ctx, pause, id, g.family) {
				checks = append(checks, skip(id, node, g.family, "check.interrupted", nil))
				continue
			}
			ran = true
			c, err := runs[id](ctx, rc, g.inv, version)
			if err != nil {
				return nil, nil, err
			}
			endChecks(ctx, c)
			checks = append(checks, c)
		}
	}
	return checks, p.families, nil
}

// wait pauses d before check on family, saying so each second; false when ctx ends first.
func wait(ctx context.Context, d time.Duration, check, family string) bool {
	start := time.Now()
	done := time.NewTimer(d)
	defer done.Stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		progress.Send(ctx, progress.Event{Kind: progress.Wait, Check: check, Family: family, Elapsed: time.Since(start), Duration: d})
		select {
		case <-ctx.Done():
			return false
		case <-done.C:
			return true
		case <-tick.C:
		}
	}
}
