package netenv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// Interface kinds. A PPP link is broadband dial-up or a VPN, which nothing on the
// host tells apart; Unknown means the platform could not tell the kind.
const (
	KindWiFi    = "wifi"
	KindWired   = "wired"
	KindTunnel  = "tunnel"
	KindPPP     = "ppp"
	KindOther   = "other"
	KindUnknown = "unknown"
)

// Route is where traffic to one address leaves this host.
type Route struct {
	Family    string // "ipv4" or "ipv6"
	Interface string // the interface's name, "" when the system does not say
	Source    netip.Addr
	Kind      string
}

// ErrNoRoute is RouteTo's error when this host cannot send to the address at all:
// no route to it, no address of its family, or only a link-local one for an
// address beyond the link.
var ErrNoRoute = errors.New("no route from this host")

// RouteTo finds the interface the kernel routes traffic to hostPort by: it connects
// a UDP socket, which sends nothing, then asks the kernel for the route from the
// source it chose (Linux) or takes the interface holding that source (elsewhere).
// A host name is resolved first.
func RouteTo(ctx context.Context, hostPort string) (Route, error) {
	c, err := netx.DialUDP(ctx, hostPort)
	if err != nil {
		if unroutable(err) {
			return Route{}, fmt.Errorf("%w: %v", ErrNoRoute, err)
		}
		return Route{}, err
	}
	local := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap().WithZone("")
	remote := c.RemoteAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	c.Close()
	if local.IsLinkLocalUnicast() && !remote.IsLinkLocalUnicast() {
		return Route{}, ErrNoRoute
	}
	r := Route{Family: "ipv6", Source: local, Kind: KindUnknown}
	if local.Is4() {
		r.Family = "ipv4"
	}
	if ifi, ok := routeInterface(local, remote); ok {
		r.Interface, r.Kind = ifi.Name, kindOf(ifi)
	}
	return r, nil
}

// Outbound is the route this host's traffic to the internet takes in family "ipv4"
// or "ipv6": RouteTo a documentation address (RFC 5737, RFC 3849), which sends nothing.
func Outbound(ctx context.Context, family string) (Route, error) {
	addr := "192.0.2.1:9"
	if family == "ipv6" {
		addr = "[2001:db8::1]:9"
	}
	return RouteTo(ctx, addr)
}

func interfaceWith(addr netip.Addr) (net.Interface, bool) {
	ifs, err := net.Interfaces()
	if err != nil {
		return net.Interface{}, false
	}
	for _, ifi := range ifs {
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap() == addr {
					return ifi, true
				}
			}
		}
	}
	return net.Interface{}, false
}

// routeTimeout bounds the route lookups Host makes.
const routeTimeout = 2 * time.Second

// Host is the result's host object: for each of families, the kind of interface the
// route to the node of the checks run on it leaves by, or, where none ran on a node,
// the Outbound route; nil when there is neither. A node is an address and port.
// Open test hosts and external tools' servers do not supply that route. It keeps
// its own deadline, so it answers after an interrupted run too.
func Host(checks []result.Check, families []string) *result.Host {
	ctx, cancel := context.WithTimeout(context.Background(), routeTimeout)
	defer cancel()
	return host(ctx, checks, families, Outbound)
}

func host(ctx context.Context, checks []result.Check, families []string, outbound func(context.Context, string) (Route, error)) *result.Host {
	var h result.Host
	for _, f := range families {
		i := slices.IndexFunc(checks, func(c result.Check) bool {
			_, err := netip.ParseAddrPort(c.Path.Node)
			return c.Path.Family == f && c.Status != result.Skip && c.Params["tool"] == nil && err == nil
		})
		ifc := result.Interface{Family: f, Route: result.RouteNode}
		if i >= 0 {
			r, err := RouteTo(ctx, checks[i].Path.Node)
			if err != nil {
				r.Kind = KindUnknown
			}
			ifc.Kind = r.Kind
		} else {
			r, err := outbound(ctx, f)
			if err != nil {
				continue
			}
			ifc.Route, ifc.Kind = result.RouteDefault, r.Kind
		}
		h.Interfaces = append(h.Interfaces, ifc)
	}
	if len(h.Interfaces) == 0 {
		return nil
	}
	return &h
}
