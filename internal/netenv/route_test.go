package netenv

import (
	"context"
	"errors"
	"net"
	"os"
	"reflect"
	"syscall"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

func TestRouteToLoopback(t *testing.T) {
	r, err := RouteTo(context.Background(), "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	if r.Family != "ipv4" || r.Interface == "" || r.Kind != KindOther || !r.Source.IsLoopback() {
		t.Fatalf("RouteTo(loopback) = %+v; want an IPv4 loopback source on a named interface of kind other", r)
	}
}

// Each family takes the route to the node of its first check that ran on one, and
// the default route where none did; a family with neither is left out.
func TestHost(t *testing.T) {
	check := func(node, family string, s result.Status) result.Check {
		return result.Check{Status: s, Path: result.Path{Node: node, Family: family}}
	}
	outbound := func(_ context.Context, family string) (Route, error) {
		if family == "ipv6" {
			return Route{}, ErrNoRoute
		}
		return Route{Family: family, Kind: KindWiFi}, nil
	}
	node := func(f, kind string) result.Interface {
		return result.Interface{Family: f, Route: result.RouteNode, Kind: kind}
	}
	def := result.Interface{Family: "ipv4", Route: result.RouteDefault, Kind: KindWiFi}
	both := []string{"ipv4", "ipv6"}
	tests := []struct {
		name     string
		checks   []result.Check
		families []string
		want     *result.Host
	}{
		{"no families", []result.Check{check("127.0.0.1:9", "ipv4", result.Pass)}, nil, nil},
		{"no checks", nil, both, &result.Host{Interfaces: []result.Interface{def}}},
		{"skipped only", []result.Check{check("127.0.0.1:9", "ipv4", result.Skip)}, both, &result.Host{Interfaces: []result.Interface{def}}},
		{"one per family", []result.Check{
			check("", "ipv4", result.Pass),
			check("speed.example", "ipv4", result.Warn),
			check("127.0.0.1:9", "ipv4", result.Warn),
			check("127.0.0.2:9", "ipv4", result.Error),
			check("[::1]:9", "ipv6", result.Skip),
		}, both, &result.Host{Interfaces: []result.Interface{node("ipv4", KindOther)}}},
		{"open server hostname", []result.Check{check("speed.example", "ipv4", result.Pass)}, both,
			&result.Host{Interfaces: []result.Interface{def}}},
		{"open server IP without a port", []result.Check{check("192.0.2.10", "ipv4", result.Pass)}, both,
			&result.Host{Interfaces: []result.Interface{def}}},
		{"iperf3 server IP and port", []result.Check{{ID: "iperf3", Status: result.Pass,
			Path: result.Path{Node: "192.0.2.10:5201", Family: "ipv4"}, Params: map[string]any{"tool": "iperf3"}}}, both,
			&result.Host{Interfaces: []result.Interface{def}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := host(t.Context(), tt.checks, tt.families, outbound); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Host = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// A connect that fails for want of a route or an address is ErrNoRoute; any other
// failure is not, and leaves the route unknown.
func TestUnroutable(t *testing.T) {
	for _, tt := range []struct {
		err  error
		want bool
	}{
		{&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", noRouteErrno)}, true},
		{&net.OpError{Op: "dial", Err: os.NewSyscallError("socket", syscall.EMFILE)}, false},
		{errors.New("lookup failed"), false},
	} {
		if got := unroutable(tt.err); got != tt.want {
			t.Errorf("unroutable(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}
