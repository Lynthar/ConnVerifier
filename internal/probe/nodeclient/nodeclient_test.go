package nodeclient

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

// An invite splits by family, IPv4 first, its host names resolved into each family
// they have; a family no address has is left out.
func TestFamilies(t *testing.T) {
	names := map[string][]netip.Addr{
		"ip4/node.example": {netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr("::ffff:192.0.2.10")},
		"ip6/node.example": {netip.MustParseAddr("2001:db8::20")},
		"ip4/v4.example":   {netip.MustParseAddr("192.0.2.30")},
	}
	lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
		if a, ok := names[network+"/"+host]; ok {
			return a, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	tests := []struct {
		addrs []string
		want  []Group
		err   bool
	}{
		{[]string{"[2001:db8::10]:7443", "192.0.2.10:7443", "node.example:7443"}, []Group{
			{"ipv4", protocol.Invite{Label: "l", Addrs: []string{"192.0.2.10:7443", "192.0.2.20:7443"}}},
			{"ipv6", protocol.Invite{Label: "l", Addrs: []string{"[2001:db8::10]:7443", "[2001:db8::20]:7443"}}},
		}, false},
		{[]string{"v4.example:7443"}, []Group{{"ipv4", protocol.Invite{Label: "l", Addrs: []string{"192.0.2.30:7443"}}}}, false},
		{[]string{"gone.example:7443"}, nil, true},
	}
	for _, tt := range tests {
		got, err := Families(t.Context(), protocol.Invite{Label: "l", Addrs: tt.addrs}, lookup)
		if (err != nil) != tt.err || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Families(%v) = %+v, %v; want %+v, error %v", tt.addrs, got, err, tt.want, tt.err)
		}
	}
}
