// Package portmap asks the default IPv4 gateway whether it speaks NAT-PMP, PCP
// or UPnP IGD and, where the protocol can tell without creating a mapping, which
// outside address it has. It only asks: it never creates or removes a mapping.
package portmap

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const (
	ID            = "portmap"
	MethodVersion = 1
)

// How each protocol answered (Params "natpmp", "pcp", "upnp").
const (
	answered = "answered"
	silent   = "silent"
	refused  = "refused" // UPnP answered but would not give its outside address
)

// Config is one run.
type Config struct {
	// Observed is this host's IPv4 address as a node saw it, invalid when no node
	// saw one; the gateway's outside address is compared with it.
	Observed netip.Addr

	gateway func(family string) (netip.Addr, error) // tests replace the routing table
	ports   ports                                   // and the protocols' ports
}

// ports are where the gateway listens: 5351 for NAT-PMP and PCP, 1900 for SSDP.
type ports struct {
	pmp, ssdp uint16
	multicast netip.AddrPort
}

var standard = ports{pmp: 5351, ssdp: 1900, multicast: netip.MustParseAddrPort("239.255.255.250:1900")}

// asked is what the three protocols said. ext is the outside address one of them
// gave, invalid when none did.
type asked struct {
	natpmp, pcp, upnp string
	ext               netip.Addr
}

// Run asks the default IPv4 gateway.
func Run(ctx context.Context, cfg Config) (c result.Check) {
	start := time.Now()
	c = result.Check{ID: ID, MethodVersion: MethodVersion, Path: result.Path{Family: "ipv4", Protocol: "udp+tcp"},
		Params: map[string]any{}, Metrics: []result.Metric{}}
	defer func() { c.ElapsedMs = time.Since(start).Milliseconds() }()
	gateway := cfg.gateway
	if gateway == nil {
		gateway = netenv.DefaultGateway
	}
	p := cfg.ports
	if p == (ports{}) {
		p = standard
	}
	gw, err := gateway("ipv4")
	switch {
	case errors.Is(err, netenv.ErrNoDefaultRoute):
		skip(&c, "gateway.skip.no_default_route")
		return c
	case errors.Is(err, netenv.ErrNoGateway):
		skip(&c, "gateway.skip.no_gateway")
		return c
	case err != nil:
		c.Status = result.Unsupported
		c.Warnings = append(c.Warnings, msg("gateway.unsupported.no_routes", map[string]any{"error": err.Error()}))
		return c
	}
	c.Params["gateway_class"] = netenv.AddrClass(gw)
	var a asked
	a.natpmp, a.pcp, a.ext = askPMP(ctx, gw, p.pmp)
	var upnpExt netip.Addr
	a.upnp, upnpExt = askUPnP(ctx, gw, p)
	if !a.ext.IsValid() {
		a.ext = upnpExt
	}
	finish(&c, a, cfg.Observed)
	return c
}

func skip(c *result.Check, key string) {
	c.Status = result.Skip
	c.Warnings = append(c.Warnings, msg(key, nil))
}

func msg(key string, params map[string]any, basis ...string) result.Message {
	return result.Message{Key: key, Params: params, Basis: basis}
}

// finish records what answered and judges the outside address: a private or
// shared one, or one other than the node saw, means another NAT beyond the gateway.
func finish(c *result.Check, a asked, observed netip.Addr) {
	c.Params["natpmp"], c.Params["pcp"], c.Params["upnp"] = a.natpmp, a.pcp, a.upnp
	var on []string
	for _, p := range []struct{ name, state string }{{"NAT-PMP", a.natpmp}, {"PCP", a.pcp}, {"UPnP", a.upnp}} {
		if p.state != silent {
			on = append(on, p.name)
		}
	}
	if len(on) > 0 {
		c.Inferences = append(c.Inferences, msg("portmap.inference.on", map[string]any{"protocols": strings.Join(on, " / ")}))
	}
	if !a.ext.IsValid() {
		c.Status = result.Unsupported
		key := "portmap.unsupported.none"
		if len(on) > 0 {
			key = "portmap.unsupported.no_address"
		}
		c.Warnings = append(c.Warnings, msg(key, nil))
		return
	}
	class := netenv.AddrClass(a.ext)
	c.Params["external_class"] = class
	if observed.IsValid() {
		if a.ext == observed.Unmap() {
			c.Params["external_vs_node"] = "same"
		} else {
			c.Params["external_vs_node"] = "different"
		}
	}
	switch {
	case class != netenv.ClassPublic:
		c.Status = result.Warn
		c.Warnings = append(c.Warnings, msg("portmap.warning.nat_beyond", nil))
	case observed.IsValid() && a.ext != observed.Unmap():
		c.Status = result.Warn
		c.Warnings = append(c.Warnings, msg("portmap.warning.other_address", nil))
	case observed.IsValid():
		c.Status = result.Pass
		c.Inferences = append(c.Inferences, msg("portmap.inference.last_nat", nil))
	default:
		c.Status = result.Pass
		c.NotProven = append(c.NotProven, msg("portmap.not_proven.no_node", nil))
	}
}
