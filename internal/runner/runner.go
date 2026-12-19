// Package runner decides whether checks may start, on which address families and
// in what order. A stress check — one that can disturb other users of the network —
// starts only after the user has seen what it will do and agreed.
package runner

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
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
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

var (
	ErrDeclined = errors.New("declined at the confirmation prompt")
	ErrNeedsYes = errors.New("stdin is not a terminal and -yes was not given")
)

// checkIDs lists the check command's checks in their running order.
var checkIDs = []string{gateway.ID, dns.ID, baseline.UDPID, baseline.TCPID, nat.PMTUID, nat.NATID, nat.InboundID,
	load.TCPID, load.QUICID, udpload.ID, portmap.ID, ndt7.ID, webload.CloudflareID, webload.LibreSpeedID, extern.OoklaID, extern.Iperf3ID}

// CheckNames lists the comma-separated names accepted by check -only.
func CheckNames() string { return strings.Join(checkIDs, ", ") }

// families are the address families, in the order the checks run on them.
var families = []string{"ipv4", "ipv6"}

// nodeChecks are the checks run on a node, with their protocols, in their order.
var nodeChecks = []struct {
	id, proto     string
	methodVersion int
}{
	{baseline.UDPID, "udp", baseline.MethodVersion},
	{baseline.TCPID, "tcp", baseline.MethodVersion},
	{nat.PMTUID, "udp", nat.PMTUMethodVersion},
	{nat.NATID, "udp", nat.MethodVersion},
	{nat.InboundID, "tcp+udp", nat.MethodVersion},
	{load.TCPID, "tcp", load.MethodVersion},
	{load.QUICID, "quic", load.MethodVersion},
	{udpload.ID, "udp", udpload.MethodVersion},
}

// Config selects the checks Check runs and holds the settings they share.
type Config struct {
	only        string // comma-separated check IDs; empty selects the local and node checks
	family      string // "4" or "6"; empty runs both
	node        string
	mlab        bool
	cloudflare  bool
	librespeed  bool
	ookla       bool
	iperf3      extern.IperfServer
	inbound     bool
	inboundPort int
	lan         bool
	rate        int
	dialTimeout time.Duration
	base        baseline.Config
	load        load.Config
	udp         udpload.Config
	ndt         ndt7.Config
	cf          webload.CloudflareConfig
	libre       webload.LibreSpeedConfig
	// Tests replace these; nil means the network and the checks themselves.
	lookup        nodeclient.Lookup
	route         routeFunc
	outbound      func(context.Context, string) (netenv.Route, error)
	savedSince    func(time.Time) ([]result.Run, error)
	runBase       func(ctx context.Context, cfg baseline.Config, inv protocol.Invite, version string) ([]result.Check, error)
	runLoad       func(ctx context.Context, cfg load.Config, inv protocol.Invite, version string, earlier []result.Check) (result.Check, error)
	runQUIC       func(ctx context.Context, cfg load.Config, inv protocol.Invite, version string, earlier []result.Check) (result.Check, error)
	runUDP        func(ctx context.Context, cfg udpload.Config, inv protocol.Invite, version string, earlier []result.Check) (result.Check, error)
	runNAT        func(ctx context.Context, cfg nat.Config, inv protocol.Invite, version string) ([]result.Check, error)
	runPortmap    func(ctx context.Context, cfg portmap.Config) result.Check
	runNDT7       openProbe[ndt7.Config]
	runCloudflare openProbe[webload.CloudflareConfig]
	runLibreSpeed openProbe[webload.LibreSpeedConfig]
}

func (cfg *Config) RegisterFlags(fs *flag.FlagSet) {
	fs.StringVar(&cfg.only, "only", "", "")
	fs.StringVar(&cfg.family, "family", "", "")
	fs.StringVar(&cfg.node, "node", "", "")
	fs.BoolVar(&cfg.mlab, "mlab", false, "")
	fs.StringVar(&cfg.ndt.ServerURL, "ndt7-server", "", "")
	fs.BoolVar(&cfg.cloudflare, "cloudflare", false, "")
	fs.BoolVar(&cfg.librespeed, "librespeed", false, "")
	fs.StringVar(&cfg.libre.ServerURL, "librespeed-server", "", "")
	fs.BoolVar(&cfg.ookla, "ookla", false, "")
	fs.Var(&cfg.iperf3, "iperf3", "")
	fs.BoolVar(&cfg.inbound, "inbound", false, "")
	fs.IntVar(&cfg.inboundPort, "inbound-port", 0, "")
	fs.BoolVar(&cfg.lan, "lan", false, "")
	cfg.cf.Token = os.Getenv(webload.CloudflareTokenEnv)
	fs.IntVar(&cfg.rate, "rate", 50, "")
	fs.DurationVar(&cfg.dialTimeout, "dial-timeout", 5*time.Second, "")
	cfg.base.RegisterFlags(fs)
	cfg.load.RegisterFlags(fs)
}

// shared gives the checks the settings they share.
func (cfg Config) shared() Config {
	cfg.base.Use(cfg.rate, cfg.dialTimeout)
	cfg.load.Use(cfg.rate, cfg.dialTimeout)
	cfg.udp.Use(cfg.load.DirMB(), cfg.dialTimeout)
	cfg.ndt.DialTimeout = cfg.dialTimeout
	cfg.cf.DialTimeout = cfg.dialTimeout
	cfg.libre.DialTimeout = cfg.dialTimeout
	return cfg
}

// Validate reports the first invalid setting, including a bad custom server URL
// or a missing token for Cloudflare or server for iperf3, or why no invite was
// found when every check selected needs one.
func (cfg Config) Validate() error {
	for _, id := range cfg.ids() {
		if !slices.Contains(checkIDs, id) {
			return i18n.Errorf("config.runner.only", map[string]any{"value": strconv.Quote(id), "checks": CheckNames()})
		}
	}
	if cfg.inboundPort < 0 || cfg.inboundPort > 65535 {
		return i18n.Errorf("config.runner.inbound_port", nil)
	}
	if cfg.family != "" && cfg.family != "4" && cfg.family != "6" {
		return i18n.Errorf("config.runner.family", map[string]any{"value": strconv.Quote(cfg.family)})
	}
	if cfg.mlab && cfg.ndt.ServerURL != "" {
		return i18n.Errorf("config.runner.mlab_server", nil)
	}
	if cfg.Selected(webload.CloudflareID) && cfg.cf.Token == "" {
		return i18n.Errorf("config.runner.cloudflare_token", map[string]any{"env": webload.CloudflareTokenEnv})
	}
	if cfg.Selected(extern.Iperf3ID) && cfg.iperf3.Host() == "" {
		return i18n.Errorf("config.runner.iperf_server", nil)
	}
	if _, _, err := cfg.openServerHosts(); err != nil {
		return err
	}
	c := cfg.shared()
	if err := c.base.Validate(); err != nil {
		return err
	}
	if err := c.load.Validate(); err != nil {
		return err
	}
	if _, err := nodeclient.ResolveInvite(cfg.node); err != nil && (!errors.Is(err, nodeclient.ErrNoInvite) || !cfg.nodeFree()) {
		return err
	}
	return nil
}

func (cfg Config) ids() []string {
	var ids []string
	for id := range strings.SplitSeq(cfg.only, ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// Selected reports whether check id runs. Either baseline runs both: they are one
// measurement, side by side in one session. Open and external checks are named by -only or
// their flags (-mlab or -ndt7-server, -cloudflare, -librespeed or -librespeed-server, -ookla, -iperf3),
// as are inbound (-inbound or -inbound-port), which listens on a port, and portmap
// (-lan), which asks the router. The one case Plan offers ndt7 instead is not a selection.
func (cfg Config) Selected(id string) bool {
	ids := cfg.ids()
	switch id {
	case ndt7.ID:
		return cfg.mlab || cfg.ndt.ServerURL != "" || slices.Contains(ids, id)
	case webload.CloudflareID:
		return cfg.cloudflare || slices.Contains(ids, id)
	case webload.LibreSpeedID:
		return cfg.librespeed || cfg.libre.ServerURL != "" || slices.Contains(ids, id)
	case extern.OoklaID:
		return cfg.ookla || slices.Contains(ids, id)
	case extern.Iperf3ID:
		return cfg.iperf3.Host() != "" || slices.Contains(ids, id)
	case nat.InboundID:
		return cfg.inbound || cfg.inboundPort != 0 || slices.Contains(ids, id)
	case portmap.ID:
		return cfg.lan || slices.Contains(ids, id)
	case baseline.UDPID, baseline.TCPID:
		return len(ids) == 0 || slices.Contains(ids, baseline.UDPID) || slices.Contains(ids, baseline.TCPID)
	}
	return len(ids) == 0 || slices.Contains(ids, id)
}

// nodeFree reports whether a check that needs no node is selected.
func (cfg Config) nodeFree() bool {
	return cfg.Selected(gateway.ID) || cfg.Selected(dns.ID) || cfg.Selected(portmap.ID) || cfg.Selected(ndt7.ID) ||
		cfg.Selected(webload.CloudflareID) || cfg.Selected(webload.LibreSpeedID) || cfg.Selected(extern.OoklaID) || cfg.Selected(extern.Iperf3ID)
}

// Plan is what Check runs, settled before the confirmation so that what the
// confirmation announces is what runs.
type Plan struct {
	cfg         Config
	families    []string // the families the checks run on
	inv         protocol.Invite
	noInvite    error // why there is no invite
	lookupErr   error // why no address of the invite resolved
	groups      []group
	open        []openCheck // ndt7, Cloudflare, LibreSpeed, Ookla, then iperf3
	interactive bool
	settle      time.Duration // the pause before a family's checks after a load
}

// group is one family's node checks: they run on inv, which holds that family's
// addresses, unless skip names why not or err why the node is out of reach.
type group struct {
	family string
	inv    protocol.Invite
	skip   string
	err    error
}

func (g group) runs() bool { return g.skip == "" && g.err == nil }

// Plan resolves the invite into its families and drops those this host has no
// route to the node on; when that is all of them, the node is out of reach. It
// settles on which families ndt7, Cloudflare, LibreSpeed and iperf3 run, and whether
// M-Lab is offered (interactive is whether stdin is a terminal). It fails when
// -family names a family the invite has no address of and every check selected
// needs a node, or when the results that count public tests cannot be read.
func (cfg Config) Plan(ctx context.Context, interactive bool) (Plan, error) {
	cfg = cfg.shared()
	if cfg.lookup == nil {
		cfg.lookup = net.DefaultResolver.LookupNetIP
	}
	p := Plan{cfg: cfg, families: families, interactive: interactive, settle: load.MaxDrain}
	if cfg.family != "" {
		p.families = []string{"ipv" + cfg.family}
	}
	if p.inv, p.noInvite = nodeclient.ResolveInvite(cfg.node); p.noInvite == nil {
		route := cfg.route
		if route == nil {
			route = netenv.RouteTo
		}
		p.groups, p.lookupErr = groupsFor(ctx, p.inv, p.families, cfg.family, cfg.lookup, route)
		if missingFamily(p.groups) && !cfg.nodeFree() {
			return Plan{}, i18n.Errorf("config.runner.missing_family", map[string]any{"family": cfg.family})
		}
	}
	if err := p.planOpen(ctx); err != nil {
		return Plan{}, err
	}
	return p, nil
}

type routeFunc func(ctx context.Context, hostPort string) (netenv.Route, error)

// groupsFor splits inv into a group per family of fams it has addresses of, in
// order. One with no route is skipped unless all are, which is an ERROR; named,
// the family -family named, gets a skipped group when inv lacks it.
func groupsFor(ctx context.Context, inv protocol.Invite, fams []string, named string, lookup nodeclient.Lookup, route routeFunc) ([]group, error) {
	byFamily, err := nodeclient.Families(ctx, inv, lookup)
	if err != nil {
		return nil, err
	}
	var groups []group
	for _, f := range fams {
		i := slices.IndexFunc(byFamily, func(g nodeclient.Group) bool { return g.Family == f })
		switch {
		case i >= 0:
			g := group{family: f, inv: byFamily[i].Invite}
			if _, err := route(ctx, g.inv.Addrs[0]); errors.Is(err, netenv.ErrNoRoute) {
				g.skip, g.err = "check.no_family", err
			}
			groups = append(groups, g)
		case named != "":
			groups = append(groups, group{family: f, skip: "check.invite_without_family"})
		}
	}
	if !slices.ContainsFunc(groups, func(g group) bool { return g.err == nil }) {
		for i := range groups {
			groups[i].skip = ""
		}
	}
	return groups, nil
}

// missingFamily reports whether -family named a family the invite lacks.
func missingFamily(groups []group) bool {
	return slices.ContainsFunc(groups, func(g group) bool { return g.skip == "check.invite_without_family" })
}

// Families are the address families the checks run on.
func (p Plan) Families() []string { return p.families }

// Loads counts the load checks that run.
func (p Plan) Loads() int {
	n := 0
	for _, g := range p.groups {
		for _, id := range []string{load.TCPID, load.QUICID} {
			if g.runs() && p.cfg.Selected(id) {
				n++
			}
		}
	}
	return n
}

// UDPLoads counts the UDP load checks that run.
func (p Plan) UDPLoads() int {
	n := 0
	for _, g := range p.groups {
		if g.runs() && p.cfg.Selected(udpload.ID) {
			n++
		}
	}
	return n
}

// Stress counts checks that must be confirmed before the run: the loads, the
// open facilities named, inbound on each family (it listens on a port) and
// portmap (it asks the router).
func (p Plan) Stress() int {
	n := p.Loads() + p.UDPLoads() + p.inbounds() + p.portmaps()
	for _, c := range p.open {
		if c.named {
			n += c.runs()
		}
	}
	return n
}

// inbounds counts the families inbound runs on.
func (p Plan) inbounds() int {
	n := 0
	for _, g := range p.groups {
		if g.runs() && p.cfg.Selected(nat.InboundID) {
			n++
		}
	}
	return n
}

// portmaps is 1 when portmap runs: on IPv4, which the run must include.
func (p Plan) portmaps() int {
	if p.cfg.Selected(portmap.ID) && slices.Contains(p.families, "ipv4") {
		return 1
	}
	return 0
}

// Notice gives the total traffic, if the plan has any, and the service and tool
// disclosures, including the per-family traffic when M-Lab will be contacted, then
// what inbound and portmap do beyond the node.
func (p Plan) Notice() []result.Message {
	var asks []result.Message
	if p.inbounds() > 0 {
		asks = append(asks, result.Message{Key: "inbound.notice"})
	}
	if p.portmaps() > 0 {
		asks = append(asks, result.Message{Key: "portmap.notice"})
	}
	return append(p.trafficNotice(), asks...)
}

func (p Plan) trafficNotice() []result.Message {
	m := p.cfg.load.Notice(p.Loads())
	udpMost, udpGbit := p.cfg.udp.Traffic()
	n := int64(p.UDPLoads())
	most := m.Params["mb"].(int64) + n*udpMost
	gbit := m.Params["gbit_mb"].(int64) + n*udpGbit
	var disclosures []result.Message
	for _, c := range p.open {
		n := int64(c.runs())
		if n == 0 {
			continue
		}
		most += n * c.maxMB
		gbit += n * c.gbitMB
		if c.maxMB == 0 {
			m.Key = "load.notice_uncapped"
		}
		if c.notice.Key != "" {
			disclosures = append(disclosures, c.notice)
		}
	}
	m.Params["gbit_mb"] = gbit
	switch {
	case m.Key == "load.notice_uncapped":
		delete(m.Params, "mb")
	case most == 0:
		return nil // nothing in the plan fills the line
	default:
		m.Params["mb"] = most
	}
	return append([]result.Message{m}, disclosures...)
}

// Confirm writes notice to out and asks before a stress check starts. yes approves
// without asking. Otherwise only an interactive "y" approves: with no terminal to
// answer from, nobody can have read the notice, so the answer is ErrNeedsYes.
func Confirm(in io.Reader, out io.Writer, interactive, yes bool, notice, prompt string) error {
	fmt.Fprintln(out, notice)
	if yes {
		return nil
	}
	if !interactive {
		return ErrNeedsYes
	}
	fmt.Fprint(out, prompt)
	line, _ := bufio.NewReader(in).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes", "是":
		return nil
	}
	return ErrDeclined
}

// Check runs p: the gateway and the resolvers of each family, then on each family
// in turn the idle baseline, pmtu, nat and inbound, the load over TCP, the load
// over QUIC and the UDP load, then portmap, then ndt7, Cloudflare and LibreSpeed
// on their planned families, Ookla once, and iperf3 on its planned families.
// None overlaps another — a path under load is not idle, and two loads share
// one bottleneck — so each waits for the last one's load to drain.
// Each load compares its round trips with its family's baseline,
// quic-load also with its family's tcp-load. Checks not selected, or that cannot
// run on a family, are reported as SKIP. It returns an error only when a
// configuration is invalid. Each probe call reports its step and each check it
// returns reports its status through the progress receiver on ctx.
func Check(ctx context.Context, p Plan, version string) ([]result.Check, error) {
	cfg := p.cfg
	steps := runSteps{total: p.Steps()}
	var checks []result.Check
	for _, h := range []struct {
		id            string
		methodVersion int
		run           func(context.Context, []string) []result.Check
	}{
		{gateway.ID, gateway.MethodVersion, func(ctx context.Context, fs []string) []result.Check { return gateway.Run(ctx, gateway.Config{}, fs) }},
		{dns.ID, dns.MethodVersion, func(ctx context.Context, fs []string) []result.Check { return dns.Run(ctx, dns.Config{}, fs) }},
	} {
		for _, f := range p.families {
			if !cfg.Selected(h.id) {
				checks = append(checks, skipped(h.id, h.methodVersion, result.Path{Family: f}, "check.not_selected", nil))
				continue
			}
			steps.begin(ctx, f, h.id)
			got := h.run(ctx, []string{f})
			endChecks(ctx, got...)
			checks = append(checks, got...)
		}
	}
	switch {
	case p.noInvite != nil:
		checks = append(checks, cfg.notRun("", "", "check.no_invite", nil)...)
	case p.lookupErr != nil:
		checks = append(checks, cfg.unreachable(p.inv.Addrs[0], "", p.lookupErr)...)
	}
	loaded := false
	for _, g := range p.groups {
		switch {
		case g.skip != "":
			node := ""
			if len(g.inv.Addrs) > 0 {
				node = g.inv.Addrs[0]
			}
			checks = append(checks, cfg.notRun(node, g.family, g.skip, map[string]any{"family": g.family})...)
			continue
		case g.err != nil:
			checks = append(checks, cfg.unreachable(g.inv.Addrs[0], g.family, g.err)...)
			continue
		}
		if loaded {
			pause(ctx, p.settle)
		}
		group, err := cfg.runGroup(ctx, g, version, p.settle, &steps)
		if err != nil {
			return nil, err
		}
		checks = append(checks, group...)
		loaded = cfg.Selected(load.TCPID) || cfg.Selected(load.QUICID) || cfg.Selected(udpload.ID)
	}
	checks = append(checks, p.runPortmap(ctx, checks, &steps))
	return p.appendOpen(ctx, checks, version, loaded, &steps)
}

// runPortmap asks the router after the node checks, with this host's IPv4
// address as a node saw it in the checks before.
func (p Plan) runPortmap(ctx context.Context, earlier []result.Check, steps *runSteps) result.Check {
	path := result.Path{Family: "ipv4", Protocol: "udp+tcp"}
	switch {
	case !p.cfg.Selected(portmap.ID):
		return skipped(portmap.ID, portmap.MethodVersion, path, "check.not_selected", nil)
	case p.portmaps() == 0:
		return skipped(portmap.ID, portmap.MethodVersion, path, "portmap.skip.no_ipv4", nil)
	}
	run := p.cfg.runPortmap
	if run == nil {
		run = portmap.Run
	}
	var observed netip.Addr
	for _, c := range earlier {
		if c.Node == nil || c.Path.Family != "ipv4" {
			continue
		}
		if ap, err := netip.ParseAddrPort(c.Node.ObservedAddr); err == nil {
			observed = ap.Addr().Unmap()
			break
		}
	}
	steps.begin(ctx, "ipv4", portmap.ID)
	c := run(ctx, portmap.Config{Observed: observed})
	endChecks(ctx, c)
	return c
}

// runGroup runs the node checks selected on g's family: the baselines, then each
// load given the checks of this family run before it. The UDP load waits settle
// after a load before it. Each session is one progress step.
func (cfg Config) runGroup(ctx context.Context, g group, version string, settle time.Duration, steps *runSteps) ([]result.Check, error) {
	runBase, runLoad, runQUIC, runUDP, runNAT := cfg.runBase, cfg.runLoad, cfg.runQUIC, cfg.runUDP, cfg.runNAT
	if runUDP == nil {
		runUDP = udpload.Run
	}
	if runNAT == nil {
		runNAT = nat.Run
	}
	if runBase == nil {
		runBase = baseline.Run
	}
	if runLoad == nil {
		runLoad = load.Run
	}
	if runQUIC == nil {
		runQUIC = load.RunQUIC
	}
	var group []result.Check
	natDone := false
	for _, nc := range nodeChecks {
		if !cfg.Selected(nc.id) {
			group = append(group, skipped(nc.id, nc.methodVersion, result.Path{Node: g.inv.Addrs[0], Family: g.family, Protocol: nc.proto}, "check.not_selected", nil))
			continue
		}
		var err error
		first := len(group)
		switch nc.id {
		case baseline.UDPID:
			steps.begin(ctx, g.family, baseline.UDPID, baseline.TCPID)
			var bs []result.Check
			bs, err = runBase(ctx, cfg.base, g.inv, version)
			group = append(group, bs...)
		case baseline.TCPID: // run with udp-baseline
			continue
		case nat.PMTUID, nat.NATID, nat.InboundID: // one session for those selected
			if natDone {
				continue
			}
			natDone = true
			nc := nat.Config{PMTU: cfg.Selected(nat.PMTUID), NAT: cfg.Selected(nat.NATID), Inbound: cfg.Selected(nat.InboundID),
				InboundPort: cfg.inboundPort, DialTimeout: cfg.dialTimeout}
			var ids []string
			for _, id := range []string{nat.PMTUID, nat.NATID, nat.InboundID} {
				if cfg.Selected(id) {
					ids = append(ids, id)
				}
			}
			steps.begin(ctx, g.family, ids...)
			var cs []result.Check
			cs, err = runNAT(ctx, nc, g.inv, version)
			group = append(group, cs...)
		case load.TCPID, load.QUICID:
			run := runLoad
			if nc.id == load.QUICID {
				run = runQUIC
			}
			var c result.Check
			steps.begin(ctx, g.family, nc.id)
			c, err = run(ctx, cfg.load, g.inv, version, group)
			group = append(group, c)
		case udpload.ID:
			if cfg.Selected(load.TCPID) || cfg.Selected(load.QUICID) {
				pause(ctx, settle) // the load before it left a queue this one has no probes to watch drain
			}
			var c result.Check
			steps.begin(ctx, g.family, nc.id)
			c, err = runUDP(ctx, cfg.udp, g.inv, version, group)
			group = append(group, c)
		}
		if err != nil {
			return nil, err
		}
		endChecks(ctx, group[first:]...)
	}
	if down, up := load.Goodputs(group); down > 0 || up > 0 {
		for i := range group {
			if group[i].ID == baseline.UDPID || group[i].ID == baseline.TCPID {
				baseline.NoteHostTraffic(&group[i], down, up)
			}
		}
	}
	return group, nil
}

// notRun reports every node check as SKIP: those selected for why, with params.
func (cfg Config) notRun(node, family, why string, params map[string]any) []result.Check {
	var checks []result.Check
	for _, nc := range nodeChecks {
		path := result.Path{Node: node, Family: family, Protocol: nc.proto}
		if cfg.Selected(nc.id) {
			checks = append(checks, skipped(nc.id, nc.methodVersion, path, why, params))
		} else {
			checks = append(checks, skipped(nc.id, nc.methodVersion, path, "check.not_selected", nil))
		}
	}
	return checks
}

// unreachable reports every node check selected as ERROR, the node out of reach
// for err — no address that resolved, or no route to any: no session could be
// asked for.
func (cfg Config) unreachable(node, family string, err error) []result.Check {
	checks := cfg.notRun(node, family, "check.not_selected", nil)
	for i := range checks {
		if cfg.Selected(checks[i].ID) {
			checks[i].Warnings = nil
			nodeclient.Failed(&checks[i], &nodeclient.Error{Kind: nodeclient.KindUnreachable, Err: err})
		}
	}
	return checks
}

// pause waits d, or until ctx ends.
func pause(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func skipped(id string, methodVersion int, path result.Path, why string, params map[string]any) result.Check {
	return result.Check{
		ID: id, MethodVersion: methodVersion, Status: result.Skip, Path: path,
		Params:   map[string]any{},
		Metrics:  []result.Metric{},
		Warnings: []result.Message{{Key: why, Params: params}},
	}
}
