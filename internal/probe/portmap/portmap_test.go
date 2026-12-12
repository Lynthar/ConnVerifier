package portmap

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

var loopback = netip.MustParseAddr("127.0.0.1")

// speaks is what a fake router answers, and the outside address it gives.
type speaks struct {
	natpmp, pcp, upnp bool
	upnpRefuses       bool
	ext               netip.Addr
}

// fakeGateway is a router on loopback that speaks what speaks says and counts
// every request, so a test can tell nothing asked for more than reading.
type fakeGateway struct {
	speaks
	ports    ports
	requests atomic.Int64
	writes   atomic.Int64 // SOAP actions other than GetExternalIPAddress
}

func startGateway(t *testing.T, g *fakeGateway) {
	t.Helper()
	ctx := t.Context()
	pmp, err := netx.ListenPacket(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ssdp, err := netx.ListenPacket(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := netx.Listen(ctx, "127.0.0.1:0", 0)
	if err != nil {
		t.Fatal(err)
	}
	unused, err := netx.ListenPacket(ctx, "127.0.0.1:0") // where the multicast search goes; nothing reads it
	if err != nil {
		t.Fatal(err)
	}
	g.ports = ports{pmp: port(pmp.LocalAddr()), ssdp: port(ssdp.LocalAddr()),
		multicast: netip.MustParseAddrPort(unused.LocalAddr().String())}
	t.Cleanup(func() { pmp.Close(); ssdp.Close(); ln.Close(); unused.Close() })

	go g.servePMP(pmp)
	go g.serveSSDP(ssdp, ln.Addr().String())
	mux := http.NewServeMux()
	mux.HandleFunc("GET /desc.xml", func(w http.ResponseWriter, _ *http.Request) {
		g.requests.Add(1)
		fmt.Fprint(w, `<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><deviceList><device>
<deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType><deviceList><device>
<deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType><serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL>
</service></serviceList></device></deviceList></device></deviceList></device></root>`)
	})
	mux.HandleFunc("POST /ctl/IPConn", func(w http.ResponseWriter, r *http.Request) {
		g.requests.Add(1)
		if !strings.HasSuffix(strings.Trim(r.Header.Get("SOAPAction"), `"`), "#GetExternalIPAddress") {
			g.writes.Add(1)
		}
		if g.upnpRefuses {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><detail><UPnPError><errorCode>606</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>`)
			return
		}
		fmt.Fprintf(w, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>`+
			`<u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">`+
			`<NewExternalIPAddress>%s</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`, g.ext)
	})
	go (&http.Server{Handler: mux}).Serve(ln)
}

func port(a net.Addr) uint16 { return netip.MustParseAddrPort(a.String()).Port() }

func (g *fakeGateway) servePMP(pc net.PacketConn) {
	buf := make([]byte, 1100)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		g.requests.Add(1)
		switch b := buf[:n]; {
		case n == 2 && b[0] == pmpVersion && b[1] == 0 && g.natpmp:
			reply := make([]byte, 12)
			reply[1] = pmpReply
			binary.BigEndian.PutUint32(reply[4:8], 1234)
			copy(reply[8:12], g.ext.AsSlice())
			pc.WriteTo(reply, from)
		case n == pcpLen && b[0] == pcpVersion && b[1] == 0 && g.pcp:
			reply := make([]byte, pcpLen)
			reply[0], reply[1] = pcpVersion, pcpReply
			pc.WriteTo(reply, from)
		case n == pcpLen && b[0] == pcpVersion && g.natpmp && !g.pcp:
			pc.WriteTo([]byte{pmpVersion, pcpReply, 0, 1}, from) // unsupported version
		}
	}
}

func (g *fakeGateway) serveSSDP(pc net.PacketConn, http string) {
	buf := make([]byte, 2048)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		g.requests.Add(1)
		if g.upnp && bytes.HasPrefix(buf[:n], []byte("M-SEARCH * HTTP/1.1\r\n")) && bytes.Contains(buf[:n], []byte(igdSearch)) {
			pc.WriteTo([]byte("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: "+igdSearch+
				"\r\nLOCATION: http://"+http+"/desc.xml\r\n\r\n"), from)
		}
	}
}

func runAgainst(t *testing.T, g *fakeGateway, observed netip.Addr) result.Check {
	t.Helper()
	startGateway(t, g)
	return Run(t.Context(), Config{Observed: observed, ports: g.ports,
		gateway: func(string) (netip.Addr, error) { return loopback, nil }})
}

func TestPortmapRules(t *testing.T) {
	public := netip.MustParseAddr("203.0.113.5")
	shared := netip.MustParseAddr("100.64.7.9")
	for _, tt := range []struct {
		name     string
		g        speaks
		observed netip.Addr
		status   result.Status
		params   map[string]any
		warn     string
	}{
		{"nothing answers", speaks{}, public, result.Unsupported,
			map[string]any{"natpmp": silent, "pcp": silent, "upnp": silent}, "portmap.unsupported.none"},
		{"only PCP, which gives no address", speaks{pcp: true}, public, result.Unsupported,
			map[string]any{"natpmp": silent, "pcp": answered, "upnp": silent}, "portmap.unsupported.no_address"},
		{"UPnP refuses the address", speaks{upnp: true, upnpRefuses: true}, public, result.Unsupported,
			map[string]any{"upnp": refused}, "portmap.unsupported.no_address"},
		{"the gateway is the last NAT", speaks{natpmp: true, pcp: true, upnp: true, ext: public}, public, result.Pass,
			map[string]any{"natpmp": answered, "pcp": answered, "upnp": answered, "external_class": "public", "external_vs_node": "same"}, ""},
		{"carrier-grade NAT beyond", speaks{natpmp: true, ext: shared}, public, result.Warn,
			map[string]any{"natpmp": answered, "pcp": silent, "external_class": "shared", "external_vs_node": "different"}, "portmap.warning.nat_beyond"},
		{"another public address", speaks{upnp: true, ext: netip.MustParseAddr("198.51.100.20")}, public, result.Warn,
			map[string]any{"upnp": answered, "external_class": "public", "external_vs_node": "different"}, "portmap.warning.other_address"},
		{"no node to compare with", speaks{upnp: true, ext: public}, netip.Addr{}, result.Pass,
			map[string]any{"upnp": answered, "external_class": "public"}, ""},
		{"an outside address of 0.0.0.0 is none", speaks{natpmp: true, upnp: true, ext: netip.IPv4Unspecified()}, public, result.Unsupported,
			map[string]any{"natpmp": answered, "upnp": refused}, "portmap.unsupported.no_address"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			g := &fakeGateway{speaks: tt.g}
			c := runAgainst(t, g, tt.observed)
			if c.Status != tt.status {
				t.Fatalf("status %s, warnings %+v, params %v", c.Status, c.Warnings, c.Params)
			}
			for k, v := range tt.params {
				if c.Params[k] != v {
					t.Errorf("param %s = %v, want %v", k, c.Params[k], v)
				}
			}
			if tt.warn != "" && (len(c.Warnings) != 1 || c.Warnings[0].Key != tt.warn) {
				t.Errorf("warnings = %+v, want %s", c.Warnings, tt.warn)
			}
			if n := g.writes.Load(); n > 0 {
				t.Errorf("%d actions other than GetExternalIPAddress", n)
			}
		})
	}
}

func TestPortmapSkipsWithoutAGateway(t *testing.T) {
	c := Run(context.Background(), Config{gateway: func(string) (netip.Addr, error) { return netip.Addr{}, netenv.ErrNoGateway }})
	if c.Status != result.Skip {
		t.Fatalf("status = %s", c.Status)
	}
}

func TestPortmapTakesOnlyTheGateway(t *testing.T) {
	loc, _ := url.Parse("http://192.0.2.1:5000/desc.xml")
	if onGateway(loc, loopback) {
		t.Fatal("a description off the gateway was accepted")
	}
}
