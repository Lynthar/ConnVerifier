package runner

import (
	"context"
	"flag"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/ports"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// portIDs are the ports command's checks in the order they run on a family.
var portIDs = []string{ports.TCPID, ports.UDPID}

// PortsConfig selects what the ports command runs. Every check of it is a stress
// check: it fills connection tables on the way.
type PortsConfig struct {
	only, family, node string
	dialTimeout        time.Duration
	ports              ports.Config
	// Tests replace these; nil means the network and the checks themselves.
	lookup nodeclient.Lookup
	route  routeFunc
	run    func(ctx context.Context, cfg ports.Config, inv protocol.Invite, version string, ids []string) ([]result.Check, error)
}

func (cfg *PortsConfig) RegisterFlags(fs *flag.FlagSet) {
	fs.StringVar(&cfg.only, "only", "", "run only these checks, comma-separated: "+strings.Join(portIDs, ", "))
	fs.StringVar(&cfg.family, "family", "", "run on one address family only: 4 or 6 (default: both, IPv4 first)")
	fs.StringVar(&cfg.node, "node", "", "invite of the node to test, or @FILE to read it from a file (default: $"+nodeclient.InviteEnv+")")
	fs.DurationVar(&cfg.dialTimeout, "dial-timeout", 5*time.Second, "timeout for reaching the node's control plane")
	cfg.ports.RegisterFlags(fs)
}

// ids are the checks selected, in the order they run.
func (cfg PortsConfig) ids() []string {
	if cfg.only == "" {
		return portIDs
	}
	var ids []string
	for _, id := range portIDs {
		for want := range strings.SplitSeq(cfg.only, ",") {
			if strings.TrimSpace(want) == id {
				ids = append(ids, id)
				break
			}
		}
	}
	return ids
}

// Validate reports the first setting that is out of range, or why no invite was
// found: every port check needs a node.
func (cfg PortsConfig) Validate() error {
	for want := range strings.SplitSeq(cfg.only, ",") {
		if want = strings.TrimSpace(want); want != "" && !slices.Contains(portIDs, want) {
			return fmt.Errorf("-only: no check %q (the checks are %s)", want, strings.Join(portIDs, ", "))
		}
	}
	if cfg.family != "" && cfg.family != "4" && cfg.family != "6" {
		return fmt.Errorf("-family must be 4 or 6, got %q", cfg.family)
	}
	pc := cfg.ports
	pc.Use(cfg.dialTimeout)
	if err := pc.Validate(); err != nil {
		return err
	}
	_, err := nodeclient.ResolveInvite(cfg.node)
	return err
}

// PortsPlan is what Ports runs, settled before the confirmation.
type PortsPlan struct {
	cfg       PortsConfig
	families  []string
	inv       protocol.Invite
	lookupErr error
	groups    []group
}

// Plan resolves the invite into its families as Config.Plan does. It fails when
// -family names a family the invite has no address of.
func (cfg PortsConfig) Plan(ctx context.Context) (PortsPlan, error) {
	p := PortsPlan{cfg: cfg, families: families}
	if cfg.family != "" {
		p.families = []string{"ipv" + cfg.family}
	}
	var err error
	if p.inv, err = nodeclient.ResolveInvite(cfg.node); err != nil {
		return PortsPlan{}, err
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
		return PortsPlan{}, fmt.Errorf("-family %s: the invite has no IPv%s address", cfg.family, cfg.family)
	}
	return p, nil
}

// Families are the address families the checks run on.
func (p PortsPlan) Families() []string { return p.families }

// Runs counts the families the checks run on.
func (p PortsPlan) Runs() int {
	n := 0
	for _, g := range p.groups {
		if g.runs() {
			n++
		}
	}
	return n
}

// Notice says what the checks that run send, for the confirmation.
func (p PortsPlan) Notice() result.Message { return p.cfg.ports.Notice(p.cfg.ids(), p.Runs()) }

// Ports runs p on each family in turn, TCP before UDP, in one session. Progress on
// ctx covers each session and its scans. Checks not selected or that cannot run
// there are SKIP. It returns an error only when a configuration is invalid.
func Ports(ctx context.Context, p PortsPlan, version string) ([]result.Check, error) {
	cfg := p.cfg
	pc := cfg.ports
	pc.Use(cfg.dialTimeout)
	run := cfg.run
	if run == nil {
		run = ports.Run
	}
	ids := cfg.ids()
	rows := func(node, family string, f func(id, proto string) result.Check) []result.Check {
		var out []result.Check
		for _, id := range portIDs {
			proto := map[string]string{ports.TCPID: "tcp", ports.UDPID: "udp"}[id]
			if slices.Contains(ids, id) {
				out = append(out, f(id, proto))
			} else {
				out = append(out, skipped(id, ports.MethodVersion, result.Path{Node: node, Family: family, Protocol: proto}, "check.not_selected", nil))
			}
		}
		return out
	}
	unreachable := func(node, family string, err error) []result.Check {
		return rows(node, family, func(id, proto string) result.Check {
			c := skipped(id, ports.MethodVersion, result.Path{Node: node, Family: family, Protocol: proto}, "", nil)
			c.Warnings = nil
			nodeclient.Failed(&c, &nodeclient.Error{Kind: nodeclient.KindUnreachable, Err: err})
			return c
		})
	}
	if p.lookupErr != nil {
		return unreachable(p.inv.Addrs[0], "", p.lookupErr), nil
	}
	var checks []result.Check
	steps := runSteps{total: p.Runs()}
	for _, g := range p.groups {
		node := ""
		if len(g.inv.Addrs) > 0 {
			node = g.inv.Addrs[0]
		}
		switch {
		case g.skip != "":
			checks = append(checks, rows(node, g.family, func(id, proto string) result.Check {
				return skipped(id, ports.MethodVersion, result.Path{Node: node, Family: g.family, Protocol: proto}, g.skip, map[string]any{"family": g.family})
			})...)
			continue
		case g.err != nil:
			checks = append(checks, unreachable(node, g.family, g.err)...)
			continue
		}
		steps.begin(ctx, g.family, ids...)
		got, err := run(ctx, pc, g.inv, version, ids)
		if err != nil {
			return nil, err
		}
		endChecks(ctx, got...)
		checks = append(checks, rows(node, g.family, func(id, _ string) result.Check {
			return got[slices.IndexFunc(got, func(c result.Check) bool { return c.ID == id })]
		})...)
	}
	return checks, nil
}
