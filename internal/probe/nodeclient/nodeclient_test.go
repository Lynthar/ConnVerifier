package nodeclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/memnet"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

func TestIdleRecord(t *testing.T) {
	ln := memnet.NewListener()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("idle method = %s", r.Method)
		}
		switch r.URL.Path {
		case protocol.PathSessions + "/large" + protocol.IdlePath:
			fmt.Fprintf(w, `{"client":%q}%s`, r.RemoteAddr, strings.Repeat(" ", protocol.MaxBody))
		case protocol.PathSessions + "/oversize" + protocol.IdlePath:
			fmt.Fprint(w, "{}"+strings.Repeat(" ", protocol.MaxIdleBody))
		default:
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"reason":"bad_request"}`)
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()
	tr := &http.Transport{DialContext: ln.Dial}
	s := Session{ctl: &controlClient{http: &http.Client{Transport: tr}, tr: tr, base: "http://node.example"}}
	s.Resp.SessionID = "large"
	first, err := s.Idle(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	next, err := s.Idle(t.Context())
	if err != nil || first.Client == "" || next.Client == first.Client {
		t.Fatalf("consecutive GETs from %q and %q: %v", first.Client, next.Client, err)
	}
	s.Resp.SessionID = "oversize"
	if _, err := s.Idle(t.Context()); !errors.Is(err, protocol.ErrMalformed) {
		t.Errorf("oversized record: %v", err)
	}
	s.Resp.SessionID = "refused"
	if _, err := s.Idle(t.Context()); err == nil || !strings.Contains(err.Error(), protocol.ErrReasonBadRequest) {
		t.Errorf("refused GET: %v", err)
	}
}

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
