//go:build !linux

package netenv

import (
	"net"
	"net/netip"
)

// routeInterface is the interface holding local, the source the system chose.
func routeInterface(local, _ netip.Addr) (net.Interface, bool) { return interfaceWith(local) }
